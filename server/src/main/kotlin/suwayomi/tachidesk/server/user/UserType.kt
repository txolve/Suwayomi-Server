package suwayomi.tachidesk.server.user

import io.javalin.http.Context
import io.javalin.http.HandlerType
import io.javalin.http.Header
import io.javalin.websocket.WsConnectContext
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import suwayomi.tachidesk.global.impl.util.Jwt
import suwayomi.tachidesk.global.model.table.UserPermissionsTable
import suwayomi.tachidesk.global.model.table.UserRolesTable
import suwayomi.tachidesk.graphql.types.AuthMode
import suwayomi.tachidesk.server.JavalinSetup.Attribute
import suwayomi.tachidesk.server.JavalinSetup.getAttribute
import suwayomi.tachidesk.server.serverConfig

sealed class UserType {
    class Admin(
        val id: Int,
        val roles: List<UserRole> = listOf(UserRole.ADMIN),
    ) : UserType()

    class User(
        val id: Int,
        val permissions: List<UserPermission>,
        val roles: List<UserRole> = listOf(UserRole.USER),
    ) : UserType()

    data object Visitor : UserType()
}

fun UserType.requireUser(): Int =
    when (this) {
        is UserType.Admin -> id
        is UserType.User -> id
        UserType.Visitor -> throw UnauthorizedException()
    }

fun UserType.requireUserWithBasicFallback(ctx: Context): Int =
    when (this) {
        is UserType.Admin -> {
            id
        }

        UserType.Visitor if ctx.getAttribute(Attribute.TachideskBasic) -> {
            1
        }

        UserType.Visitor -> {
            ctx.header("WWW-Authenticate", "Basic")
            throw UnauthorizedException()
        }

        is UserType.User -> {
            id
        }
    }

suspend fun getUserFromToken(token: String?): UserType {
    if (serverConfig.authMode.value != AuthMode.UI_LOGIN && serverConfig.authMode.value != AuthMode.OIDC) {
        return UserType.Admin(1)
    }

    if (token.isNullOrBlank()) {
        return UserType.Visitor
    }

    return Jwt.verifyJwt(token)
}

fun UserType.requirePermissions(vararg permissions: UserPermission) {
    when (this) {
        is UserType.Admin -> {}

        is UserType.User -> {
            val userPermissions = this.permissions
            if (!permissions.all { it in userPermissions }) {
                throw ForbiddenException()
            }
        }

        UserType.Visitor -> {
            throw UnauthorizedException()
        }
    }
}

suspend fun getUserFromContext(ctx: Context): UserType {
    fun cookieValid(): Boolean {
        val username = ctx.sessionAttribute<String>("logged-in") ?: return false
        return username == serverConfig.authUsername.value
    }

    return when (serverConfig.authMode.value) {
        // NOTE: Basic Auth is expected to have been validated by JavalinSetup
        AuthMode.NONE, AuthMode.BASIC_AUTH -> {
            UserType.Admin(1)
        }

        AuthMode.SIMPLE_LOGIN -> {
            if (cookieValid()) UserType.Admin(1) else UserType.Visitor
        }

        AuthMode.UI_LOGIN, AuthMode.OIDC -> {
            val authentication = ctx.header(Header.AUTHORIZATION) ?: ctx.cookie("suwayomi-server-token")
            val token = authentication?.substringAfter("Bearer ") ?: ctx.queryParam("token")

            // SECURITY: query-param tokens are safe-method-only. A ?token= credential
            // lives in proxy/access logs and browser/app history; if it could authorize
            // mutations, a leaked log line would grant permanent write access. OPDS
            // catalogs and image fetches are all GET/HEAD, so no legitimate client
            // loses functionality. Header/cookie credentials are unaffected.
            val isSafeMethod = ctx.method() == HandlerType.GET || ctx.method() == HandlerType.HEAD
            val tokenIsSensitive = ctx.queryParam("token") != null && !isSafeMethod
            if (tokenIsSensitive) {
                return UserType.Visitor
            }

            // App passwords: native reader apps present them as Bearer tokens or as
            // Basic-auth credentials (username is conventionally the token "name",
            // password the token itself). SSO accounts carry no password, so this is
            // their only credential path for non-browser clients.
            val appPasswordUser = authentication?.let { resolveAppPasswordFromAuthentication(it) }
            if (appPasswordUser != null) {
                return appPasswordUser
            }
            ctx.basicAuthCredentials()?.let { (basicUsername, basicPassword) ->
                val patUser = resolveAppPasswordFromBasic(basicUsername, basicPassword)
                if (patUser != null) {
                    return patUser
                }
            }
            if (token != null && token.startsWith(AppPasswordService.TOKEN_FORMAT_PREFIX)) {
                // e.g. "?token=" on image/OPDS URLs where headers are impractical
                return resolveAppPasswordUser(token) ?: getUserFromToken(token)
            }

            getUserFromToken(token)
        }
    }
}

/**
 * Extracts an app-password token from the Authorization header when the header is
 * "Bearer suwayomi_pat_...". Returns null when the header carries something else
 * (a JWT, Basic credentials, or absent).
 */
private fun resolveAppPasswordFromAuthentication(authentication: String): UserType? {
    if (!authentication.startsWith("Bearer ")) {
        return null
    }
    val candidate = authentication.substringAfter("Bearer ").trim()
    if (!candidate.startsWith(AppPasswordService.TOKEN_FORMAT_PREFIX)) {
        return null
    }
    return resolveAppPasswordUser(candidate)
}

/**
 * App password presented as Basic credentials. Apps vary in which field they put
 * the token in; accept either (username, password) arrangement being the token.
 */
private fun resolveAppPasswordFromBasic(
    username: String,
    password: String,
): UserType? {
    if (password.startsWith(AppPasswordService.TOKEN_FORMAT_PREFIX)) {
        return resolveAppPasswordUser(password)
    }
    if (username.startsWith(AppPasswordService.TOKEN_FORMAT_PREFIX)) {
        return resolveAppPasswordUser(username)
    }
    return null
}

/**
 * Verifies an app-password token and resolves its owner to a UserType with
 * roles/permissions loaded from the DB (mirrors what Jwt.verifyJwt rebuilds
 * from claims, but from the live tables since PATs are stateful credentials).
 */
private fun resolveAppPasswordUser(token: String): UserType? {
    val userId = AppPasswordService.verify(token) ?: return null

    return transaction {
        val roles =
            UserRolesTable
                .selectAll()
                .where { UserRolesTable.user eq userId }
                .mapNotNull { row -> UserRole.entries.find { it.name == row[UserRolesTable.role] } }

        val permissions =
            UserPermissionsTable
                .selectAll()
                .where { UserPermissionsTable.user eq userId }
                .mapNotNull { row -> UserPermission.entries.find { it.name == row[UserPermissionsTable.permission] } }

        if (roles.any { it == UserRole.ADMIN }) {
            UserType.Admin(id = userId, roles = roles)
        } else {
            UserType.User(id = userId, permissions = permissions, roles = roles)
        }
    }
}

suspend fun getUserFromWsContext(ctx: WsConnectContext): UserType {
    fun cookieValid(): Boolean {
        val username = ctx.sessionAttribute<String>("logged-in") ?: return false
        return username == serverConfig.authUsername.value
    }

    return when (serverConfig.authMode.value) {
        // NOTE: Basic Auth is expected to have been validated by JavalinSetup
        AuthMode.NONE, AuthMode.BASIC_AUTH -> {
            UserType.Admin(1)
        }

        AuthMode.SIMPLE_LOGIN -> {
            if (cookieValid()) UserType.Admin(1) else UserType.Visitor
        }

        AuthMode.UI_LOGIN, AuthMode.OIDC -> {
            val authentication =
                ctx.header(Header.AUTHORIZATION) ?: ctx.cookie("suwayomi-server-token")
            val token = authentication?.substringAfter("Bearer ") ?: ctx.queryParam("token")

            // App passwords over WebSocket: Bearer (graphql-ws connectionParams) or
            // ?token= on the URL. Basic-auth presentation is NOT supported here:
            // WsConnectContext does not expose basicAuthCredentials() (Context-only API,
            // see javalin.io docs; issue #1341) and socket consumers are graphql-ws
            // clients that speak Bearer anyway.
            val appPasswordUser = authentication?.let { resolveAppPasswordFromAuthentication(it) }
            if (appPasswordUser != null) {
                return appPasswordUser
            }
            if (token != null && token.startsWith(AppPasswordService.TOKEN_FORMAT_PREFIX)) {
                return resolveAppPasswordUser(token) ?: getUserFromToken(token)
            }

            getUserFromToken(token)
        }
    }
}

class UnauthorizedException : IllegalStateException("Unauthorized")

class ForbiddenException : IllegalStateException("Forbidden")
