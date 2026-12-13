package suwayomi.tachidesk.server.user

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import com.auth0.jwk.JwkException
import com.auth0.jwk.JwkProvider
import com.auth0.jwk.JwkProviderBuilder
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.exceptions.JWTVerificationException
import com.auth0.jwt.interfaces.DecodedJWT
import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import suwayomi.tachidesk.global.impl.util.Bcrypt
import suwayomi.tachidesk.global.model.table.UserAccountTable
import suwayomi.tachidesk.global.model.table.UserPermissionsTable
import suwayomi.tachidesk.global.model.table.UserRolesTable
import suwayomi.tachidesk.manga.impl.Category
import suwayomi.tachidesk.manga.model.table.CategoryTable
import suwayomi.tachidesk.server.serverConfig
import java.net.URL
import java.net.URLEncoder
import java.security.interfaces.RSAPublicKey
import java.util.UUID
import java.util.concurrent.TimeUnit

/**
 * Minimal OIDC (Authorization Code Flow) client used by the OIDC auth mode.
 *
 * The server remains the only issuer of session tokens: the IdP is consulted
 * solely to prove identity during the login round trip. Discovery documents
 * and signing keys are cached per issuer.
 *
 * Not yet implemented: PKCE and nonce. Acceptable for a confidential client
 * (the client secret never touches the browser) behind an HTTPS reverse
 * proxy, but worth adding before exposing the instance publicly.
 */
object OidcClient {
    private val logger = KotlinLogging.logger {}
    private val json = Json { ignoreUnknownKeys = true }
    private val httpClient = OkHttpClient()

    data class ProviderMetadata(
        val authorizationEndpoint: String,
        val tokenEndpoint: String,
        val jwksUri: String,
    )

    @Volatile
    private var metadataIssuer: String? = null

    @Volatile
    private var metadata: ProviderMetadata? = null

    @Volatile
    private var jwkProviderUri: String? = null

    @Volatile
    private var jwkProvider: JwkProvider? = null

    // The issuer must match the id_token's iss claim EXACTLY, including any
    // trailing slash - see OidcUrls.parseIssuer for the full contract.
    private fun issuer(): String = OidcUrls.parseIssuer(serverConfig.oidcIssuer.value)

    private fun httpGet(url: String): String =
        httpClient
            .newCall(
                Request
                    .Builder()
                    .url(url)
                    .get()
                    .build(),
            ).execute()
            .use { response ->
                if (!response.isSuccessful) {
                    throw IllegalStateException("Request to $url failed with HTTP ${response.code}")
                }
                response.body?.string() ?: throw IllegalStateException("Response from $url had no body")
            }

    // public: the login endpoint builds the redirect URL from the cached metadata
    suspend fun metadata(): ProviderMetadata {
        val issuer = issuer()
        metadata?.takeIf { metadataIssuer == issuer }?.let { return it }

        return withContext(Dispatchers.IO) {
            // OidcUrls.discoveryUrl strips the trailing slash for the join only;
            // the claim-verification issuer retains it.
            val obj = json.parseToJsonElement(httpGet(OidcUrls.discoveryUrl(issuer))).jsonObject
            ProviderMetadata(
                authorizationEndpoint = obj.getValue("authorization_endpoint").jsonPrimitive.content,
                tokenEndpoint = obj.getValue("token_endpoint").jsonPrimitive.content,
                jwksUri = obj.getValue("jwks_uri").jsonPrimitive.content,
            ).also {
                metadata = it
                metadataIssuer = issuer
            }
        }
    }

    private fun jwkProvider(jwksUri: String): JwkProvider =
        jwkProvider?.takeIf { jwkProviderUri == jwksUri }
            ?: JwkProviderBuilder(URL(jwksUri))
                .cached(10, 24, TimeUnit.HOURS)
                .rateLimited(10, 1, TimeUnit.MINUTES)
                .build()
                .also {
                    jwkProvider = it
                    jwkProviderUri = jwksUri
                }

    private fun urlEncode(value: String): String = URLEncoder.encode(value, Charsets.UTF_8)

    fun authorizationUrl(
        metadata: ProviderMetadata,
        state: String,
        redirectUri: String,
    ): String =
        metadata.authorizationEndpoint +
            "?response_type=code" +
            "&client_id=${urlEncode(serverConfig.oidcClientId.value)}" +
            "&redirect_uri=${urlEncode(redirectUri)}" +
            "&scope=${urlEncode(serverConfig.oidcScopes.value.joinToString(" "))}" +
            "&state=${urlEncode(state)}"

    /**
     * Exchanges the authorization code for tokens, verifies the id_token against the
     * provider's JWKS, and maps the subject claim onto a local user id - creating the
     * account first when auto-provisioning is enabled.
     */
    suspend fun exchangeForUserId(
        code: String,
        redirectUri: String,
    ): Int {
        val metadata = metadata()
        val idToken =
            withContext(Dispatchers.IO) {
                val form =
                    FormBody
                        .Builder()
                        .add("grant_type", "authorization_code")
                        .add("code", code)
                        .add("client_id", serverConfig.oidcClientId.value)
                        .add("client_secret", serverConfig.oidcClientSecret.value)
                        .add("redirect_uri", redirectUri)
                        .build()
                val request =
                    Request
                        .Builder()
                        .url(metadata.tokenEndpoint)
                        .post(form)
                        .build()
                httpClient
                    .newCall(request)
                    .execute()
                    .use { response ->
                        if (!response.isSuccessful) {
                            throw IllegalStateException("OIDC token endpoint answered HTTP ${response.code}")
                        }
                        val body = response.body?.string() ?: throw IllegalStateException("Empty token response")
                        return@withContext json
                            .parseToJsonElement(body)
                            .jsonObject
                            .getValue("id_token")
                            .jsonPrimitive
                            .content
                    }
            }

        // Verification failures must surface as 401, not 500: the id_token and its
        // kid header are attacker-influenced (redirect through the IdP), so any
        // malformed input belongs in the auth-rejection path. The JWKS fetch rate
        // limiter caps amplification from garbage kid values.
        val claims =
            try {
                verifyIdToken(idToken, metadata.jwksUri)
            } catch (e: JwkException) {
                logger.warn(e) { "Failed to resolve id_token signing key" }
                throw UnauthorizedException()
            } catch (e: JWTVerificationException) {
                logger.warn { "Rejected id_token: ${e.message}" }
                throw UnauthorizedException()
            }

        // OIDC Core 3.1.3.7: an id_token addressed to several audiences is only
        // valid for us when azp names this client. java-jwt's withAudience()
        // passes on containment, so the multi-audience case needs this explicit
        // check to prevent token mix-up between clients of the same provider.
        if (claims.audience.size > 1) {
            val authorizedParty = claims.getClaim("azp").asString()
            if (authorizedParty != serverConfig.oidcClientId.value) {
                logger.warn { "Multi-audience id_token rejected: azp does not name this client" }
                throw UnauthorizedException()
            }
        }

        val subject = claims.subject ?: throw UnauthorizedException()
        val usernameHint = claims.getClaim("preferred_username").asString() ?: claims.getClaim("email").asString()

        return linkUserId(subject, usernameHint)
    }

    private fun verifyIdToken(
        idToken: String,
        jwksUri: String,
    ): DecodedJWT {
        val unverified = JWT.decode(idToken)
        val kid = unverified.keyId ?: throw JWTVerificationException("id_token header has no kid")
        val jwk = jwkProvider(jwksUri).get(kid)
        val algorithm =
            when (jwk.algorithm ?: unverified.algorithm ?: "RS256") {
                "RS256" -> Algorithm.RSA256(jwk.publicKey as RSAPublicKey, null)
                "RS384" -> Algorithm.RSA384(jwk.publicKey as RSAPublicKey, null)
                "RS512" -> Algorithm.RSA512(jwk.publicKey as RSAPublicKey, null)
                else -> throw JWTVerificationException("Unsupported id_token algorithm '${unverified.algorithm}'")
            }

        return JWT
            .require(algorithm)
            .withIssuer(issuer())
            .withAudience(serverConfig.oidcClientId.value)
            .acceptLeeway(60)
            .build()
            .verify(idToken)
    }

    private fun linkUserId(
        subject: String,
        usernameHint: String?,
    ): Int =
        transaction {
            val existingId =
                UserAccountTable
                    .selectAll()
                    .where { UserAccountTable.oidcSubject eq subject }
                    .firstOrNull()
                    ?.get(UserAccountTable.id)
                    ?.value

            when {
                existingId != null -> {
                    existingId
                }

                serverConfig.oidcAutoProvision.value -> {
                    createUser(subject, usernameHint.orEmpty())
                }

                else -> {
                    logger.warn { "OIDC login for unlinked subject refused (auto-provision disabled)" }
                    throw UnauthorizedException()
                }
            }
        }

    private fun createUser(
        subject: String,
        usernameHint: String,
    ): Int {
        val base = usernameHint.ifBlank { subject }.take(64).replace(Regex("[^A-Za-z0-9._-]"), "_")
        var username = base.ifBlank { "oidc-user" }
        var suffix = 1
        while (UserAccountTable.selectAll().where { UserAccountTable.username eq username }.any()) {
            suffix++
            username = "${base.take(60)}-$suffix"
        }

        // Random unusable password: SSO-provisioned accounts can never be logged into locally
        val password = Bcrypt.encryptPassword(UUID.randomUUID().toString())
        val userId =
            UserAccountTable.insert { insert ->
                insert[UserAccountTable.username] = username
                insert[UserAccountTable.password] = password
                insert[UserAccountTable.oidcSubject] = subject
            } get UserAccountTable.id

        UserRolesTable.insert { insert ->
            insert[UserRolesTable.user] = userId.value
            insert[UserRolesTable.role] = UserRole.USER.name
        }

        // Mirror UserCodeService.createUser: a new user needs a Default category row, or the
        // category-driven Library view renders nothing (manga still appear in Updates, which
        // read MANGAUSER directly). Same for the default permission set.
        CategoryTable.insert {
            it[CategoryTable.name] = Category.DEFAULT_CATEGORY_NAME
            it[CategoryTable.isDefault] = true
            it[CategoryTable.isDefaultCategory] = true
            it[CategoryTable.user] = userId.value
        }

        UserPermissionsTable.batchInsert(UserPermission.defaultPermissions) { permission ->
            this[UserPermissionsTable.user] = userId.value
            this[UserPermissionsTable.permission] = permission.name
        }

        logger.info { "Auto-provisioned OIDC account '$username' (subject $subject)" }
        return userId.value
    }
}
