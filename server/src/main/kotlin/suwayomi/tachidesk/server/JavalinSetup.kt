package suwayomi.tachidesk.server

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import eu.kanade.tachiyomi.network.HttpException
import gg.jte.ContentType
import gg.jte.TemplateEngine
import io.github.oshai.kotlinlogging.KotlinLogging
import io.javalin.Javalin
import io.javalin.apibuilder.ApiBuilder.after
import io.javalin.apibuilder.ApiBuilder.path
import io.javalin.config.RoutesConfig
import io.javalin.http.Context
import io.javalin.http.HandlerType
import io.javalin.http.Header
import io.javalin.http.HttpStatus
import io.javalin.http.NotFoundResponse
import io.javalin.http.RedirectResponse
import io.javalin.http.UnauthorizedResponse
import io.javalin.json.JavalinJackson3
import io.javalin.rendering.template.JavalinJte
import io.javalin.websocket.WsContext
import jakarta.servlet.ServletException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.future.future
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.eclipse.jetty.ee10.servlet.SessionHandler
import org.eclipse.jetty.http.HttpCookie
import org.eclipse.jetty.server.ServerConnector
import suwayomi.tachidesk.global.GlobalAPI
import suwayomi.tachidesk.global.impl.util.Jwt
import suwayomi.tachidesk.graphql.GraphQL
import suwayomi.tachidesk.graphql.types.AuthMode
import suwayomi.tachidesk.i18n.LocalizationHelper
import suwayomi.tachidesk.i18n.MR
import suwayomi.tachidesk.manga.MangaAPI
import suwayomi.tachidesk.manga.impl.util.network.isHostUnreachable
import suwayomi.tachidesk.opds.OpdsAPI
import suwayomi.tachidesk.server.user.ForbiddenException
import suwayomi.tachidesk.server.user.OidcClient
import suwayomi.tachidesk.server.user.UnauthorizedException
import suwayomi.tachidesk.server.user.UserType
import suwayomi.tachidesk.server.user.getUserFromContext
import suwayomi.tachidesk.server.user.getUserFromWsContext
import suwayomi.tachidesk.server.util.Browser
import suwayomi.tachidesk.server.util.ServerSubpath
import suwayomi.tachidesk.server.util.WebInterfaceManager
import java.io.IOException
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.URI
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CompletableFuture
import kotlin.concurrent.thread
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import org.eclipse.jetty.http.HttpException as JettyHttpException

object JavalinSetup {
    private val logger = KotlinLogging.logger {}

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun <T> future(block: suspend CoroutineScope.() -> T): CompletableFuture<T> = scope.future(block = block)

    fun javalinSetup() {
        val app =
            Javalin.start { config ->
                val templateEngine = TemplateEngine.createPrecompiled(ContentType.Html)
                config.fileRenderer(JavalinJte(templateEngine))

                config.jsonMapper(JavalinJackson3())

                WebInterfaceManager.setup(config)

                // config.registerPlugin(OpenApiPlugin(getOpenApiOptions()))

                var connectorAdded = false
                config.jetty.modifyServer { server ->
                    if (!connectorAdded) {
                        val connector =
                            ServerConnector(server).apply {
                                host = serverConfig.ip.value
                                port = serverConfig.port.value
                            }
                        server.addConnector(connector)

                        serverConfig.subscribeTo(
                            combine(
                                serverConfig.ip,
                                serverConfig.port,
                            ) { ip, port -> Pair(ip, port) },
                            { (newIp, newPort) ->
                                val oldIp = connector.host
                                val oldPort = connector.port

                                connector.host = newIp
                                connector.port = newPort
                                connector.stop()
                                connector.start()

                                logger.info { "Server ip and/or port changed from $oldIp:$oldPort to $newIp:$newPort " }
                            },
                        )
                        connectorAdded = true
                    }
                }

                config.jetty.modifyServletContextHandler {
                    it.sessionHandler =
                        SessionHandler().apply {
                            setHttpOnly(true)
                            sameSite = HttpCookie.SameSite.STRICT
                        }
                }

                config.bundledPlugins.enableCors { cors ->
                    cors.addRule {
                        it.path = ServerSubpath.maybeAddAsPrefix("api/*")
                        it.allowCredentials = false
                        it.reflectClientOrigin = true
                    }
                }

                config.routes.defineCore()
                config.routes.apiBuilder {
                    path(ServerSubpath.maybeAddAsPrefix("api/")) {
                        path("v1/") {
                            GlobalAPI.defineEndpoints()
                            MangaAPI.defineEndpoints()
                        }

                        OpdsAPI.defineEndpoints()
                        GraphQL.defineEndpoints()

                        after { ctx ->
                            // If not matched, the request was for an invalid endpoint
                            // Return a 404 instead of redirecting to the UI for usability
                            if (ctx.endpoints().lastHttpEndpoint()?.path == null || ctx.endpoints().lastHttpEndpoint()?.path == "*") {
                                throw NotFoundResponse()
                            }
                        }
                    }
                }

                config.events.serverStarted {
                    val addresses =
                        try {
                            when (serverConfig.ip.value) {
                                "0.0.0.0" -> listOf("127.0.0.1") + getIPv4Addresses()
                                else -> listOf("127.0.0.1", serverConfig.ip.value)
                            }
                        } catch (e: Exception) {
                            logger.warn(e) { "Error getting IPv4 addresses" }
                            listOf("127.0.0.1")
                        }

                    logger.info {
                        val port = serverConfig.port.value
                        buildString {
                            appendLine("Server is available at:")

                            addresses
                                .distinct()
                                .forEach { address ->
                                    appendLine("  http://$address:$port")
                                }
                        }.trimEnd()
                    }
                    if (serverConfig.initialOpenInBrowserEnabled.value) {
                        scope.launch {
                            withTimeoutOrNull(10.seconds) {
                                WebInterfaceManager.isSetupComplete.first { it }
                            }
                            Browser.openInBrowser()
                        }
                    }
                }
            }

        // when JVM is prompted to shutdown, stop javalin gracefully
        Runtime.getRuntime().addShutdownHook(
            thread(start = false) {
                app.stop()
            },
        )
    }

    fun RoutesConfig.defineCore() {
        val loginPath = ServerSubpath.maybeAddAsPrefix("/login.html")

        get(loginPath) { ctx ->
            val randomToken = UUID.randomUUID().toString()
            ctx.sessionAttribute("form-csrf-token", randomToken)
            val locale: Locale = LocalizationHelper.ctxToLocale(ctx)
            ctx.header("content-type", "text/html")
            val httpCacheSeconds = 1.days.inWholeSeconds
            ctx.header("cache-control", "max-age=$httpCacheSeconds")
            ctx.render(
                "Login.jte",
                mapOf(
                    "locale" to locale,
                    "error" to "",
                    "csrf_token" to randomToken,
                ),
            )
        }

        post(loginPath) { ctx ->
            val locale: Locale = LocalizationHelper.ctxToLocale(ctx)
            val sessionToken = ctx.sessionAttribute<String>("form-csrf-token")
            val username = ctx.formParam("user")
            val password = ctx.formParam("pass")
            val isValid =
                username == serverConfig.authUsername.value &&
                    password == serverConfig.authPassword.value

            val error =
                if (sessionToken == null || ctx.formParam("csrf-token") != sessionToken) {
                    MR.strings.login_csrf_expired.localized(locale)
                } else if (!isValid) {
                    MR.strings.login_failed.localized(locale)
                } else {
                    ctx.req().changeSessionId()
                    val redirect = ctx.queryParam("redirect") ?: ServerSubpath.maybeAddAsPrefix("/")
                    val uri = URI(redirect)
                    if (uri.host != null || uri.scheme != null) {
                        throw IllegalArgumentException("Given redirect is not relative, refusing")
                    }
                    // NOTE: We currently have no session handler attached.
                    // Thus, all sessions are stored in memory and not persisted.
                    // Furthermore, default session timeout appears to be 30m
                    ctx.header("Location", redirect)
                    ctx.sessionAttribute("logged-in", username)
                    throw RedirectResponse(HttpStatus.SEE_OTHER)
                }

            ctx.req().session.invalidate()
            val randomToken = UUID.randomUUID().toString()
            ctx.sessionAttribute("form-csrf-token", randomToken)
            ctx.header("content-type", "text/html")
            ctx.render(
                "Login.jte",
                mapOf(
                    "locale" to locale,
                    "error" to error,
                    "csrf_token" to randomToken,
                ),
            )
        }

        beforeMatched { ctx ->
            val isWebManifest =
                listOf("site.webmanifest", "manifest.json", "login.html").any {
                    ctx.path().endsWith(it)
                }
            val isPageIcon =
                ctx.path().startsWith('/') &&
                    !ctx.path().substring(1).contains('/') &&
                    listOf(".png", ".jpg", ".ico").any { ctx.path().endsWith(it) }
            val isPreFlight = ctx.method() == HandlerType.OPTIONS
            val isApi = ctx.path().startsWith(ServerSubpath.maybeAddAsPrefix("/api/"))
            val isOidcEndpoint =
                ctx.path() == ServerSubpath.maybeAddAsPrefix("/api/v1/oidc/login") ||
                    ctx.path() == ServerSubpath.maybeAddAsPrefix("/api/v1/oidc/callback")

            val requiresAuthentication = !isPreFlight && !isPageIcon && !isWebManifest && !isOidcEndpoint
            if (!requiresAuthentication) {
                return@beforeMatched
            }

            val authMode = serverConfig.authMode.value

            fun credentialsValid(): Boolean {
                val basicAuthCredentials = ctx.basicAuthCredentials() ?: return false
                val (username, password) = basicAuthCredentials
                return username == serverConfig.authUsername.value &&
                    password == serverConfig.authPassword.value
            }

            fun cookieValid(): Boolean {
                val username = ctx.sessionAttribute<String>("logged-in") ?: return false
                return username == serverConfig.authUsername.value
            }

            if (authMode == AuthMode.SIMPLE_LOGIN && !cookieValid() && !isApi) {
                val url =
                    "$loginPath?redirect=" +
                        URLEncoder.encode(ctx.path() + (ctx.queryString()?.let { "?" + it } ?: ""), Charsets.UTF_8)
                ctx.header("Location", url)
                throw RedirectResponse(HttpStatus.SEE_OTHER)
            }

            if (authMode == AuthMode.BASIC_AUTH && !credentialsValid()) {
                ctx.header("WWW-Authenticate", "Basic")
                throw UnauthorizedResponse()
            }

            if (authMode == AuthMode.BASIC_AUTH && ctx.sessionAttribute<String>("csrf-token") == null) {
                val randomToken = UUID.randomUUID().toString()
                ctx.sessionAttribute("csrf-token", randomToken)
                ctx.res().addHeader(
                    "Set-Cookie",
                    "suwayomi-basic-csrf=$randomToken; Path=${ServerSubpath.maybeAddAsPrefix("/")}; HttpOnly; SameSite=Strict",
                )
            }

            ctx.setAttribute(Attribute.TachideskUser, runBlocking { getUserFromContext(ctx) })
            ctx.setAttribute(Attribute.TachideskBasic, credentialsValid())

            // Referrer-Policy: same-origin - tokens ride ?token= on image/OPDS URLs
            // (safe methods only, per UserType.kt); without this, a response loaded
            // with such a URL would leak the full query string - token included - in
            // the Referer header to any third-party resource or link target.
            ctx.header("Referrer-Policy", "same-origin")

            // CSRF guard for cookie-authenticated unsafe requests (UI_LOGIN/OIDC).
            // The JWT session cookie suwayomi-server-token is SameSite=Lax (it must be, to
            // survive the IdP redirect back), so a cross-site <form> POST ships the cookie
            // and reaches GraphQL mutations. Requests carrying an Authorization header or
            // Basic credentials (reader apps, PATs) are exempt - browsers force those
            // same-origin in practice and native clients don't send Origin at all.
            enforceSameOriginForCookieAuth(ctx)
        }

        wsBeforeUpgrade { ctx ->
            val authMode = serverConfig.authMode.value

            fun credentialsValid(): Boolean {
                val basicAuthCredentials = ctx.basicAuthCredentials() ?: return false
                val (username, password) = basicAuthCredentials
                return username == serverConfig.authUsername.value &&
                    password == serverConfig.authPassword.value
            }

            if (authMode == AuthMode.BASIC_AUTH && !credentialsValid()) {
                ctx.header("WWW-Authenticate", "Basic")
                throw UnauthorizedResponse()
            }
        }

        wsBefore {
            it.onConnect { ctx ->
                ctx.setAttribute(Attribute.TachideskUser, runBlocking { getUserFromWsContext(ctx) })
            }
        }

        // OIDC SSO: browser-facing authorization endpoints. Unlike the REST/GraphQL
        // surface, these must stay anonymous-accessible in all auth modes.
        get(ServerSubpath.maybeAddAsPrefix("/api/v1/oidc/login")) { ctx ->
            if (serverConfig.authMode.value != AuthMode.OIDC) {
                throw NotFoundResponse()
            }

            val state = UUID.randomUUID().toString()
            // runBlocking: Javalin handlers are not coroutines; matches beforeMatched usage
            val metadata = runBlocking { OidcClient.metadata() }
            val uri = redirectUri(ctx)
            // State rides in a dedicated SameSite=Lax cookie instead of the servlet session:
            // sessions here are SameSite=Strict, so a session-stored state would never
            // survive the IdP's cross-site redirect back to the callback endpoint.
            ctx.header("Location", OidcClient.authorizationUrl(metadata, state, uri))
            ctx.res().addHeader(
                "Set-Cookie",
                "suwayomi-oidc-state=$state; Path=${ServerSubpath.maybeAddAsPrefix("/")}; HttpOnly; SameSite=Lax; Max-Age=600" +
                    if (isHttps(ctx)) "; Secure" else "",
            )
            throw RedirectResponse(HttpStatus.SEE_OTHER)
        }

        get(ServerSubpath.maybeAddAsPrefix("/api/v1/oidc/callback")) { ctx ->
            if (serverConfig.authMode.value != AuthMode.OIDC) {
                throw NotFoundResponse()
            }

            val state = ctx.queryParam("state")
            val code = ctx.queryParam("code")
            val error = ctx.queryParam("error")
            if (error != null) {
                logger.warn { "OIDC provider returned an error: $error" }
                throw UnauthorizedResponse()
            }
            if (code.isNullOrBlank()) {
                throw UnauthorizedResponse()
            }

            val expectedState = ctx.cookie("suwayomi-oidc-state")
            // single use: invalidate the state cookie before validating it
            ctx.res().addHeader(
                "Set-Cookie",
                "suwayomi-oidc-state=; Path=${ServerSubpath.maybeAddAsPrefix("/")}; HttpOnly; SameSite=Lax; Max-Age=0",
            )
            if (expectedState == null || !MessageDigest.isEqual(expectedState.toByteArray(), state.orEmpty().toByteArray())) {
                logger.warn { "OIDC callback state mismatch" }
                throw UnauthorizedResponse()
            }

            val userId = runBlocking { OidcClient.exchangeForUserId(code, redirectUri(ctx)) }
            val tokens = runBlocking { Jwt.generateJwt(userId) }

            // The session token is a stateless JWT cookie, so unlike simple_login there is
            // no servlet session id left to rotate on this flow.
            val redirect = safeRelativeRedirect(ctx.queryParam("redirect"))
            ctx.res().addHeader(
                "Set-Cookie",
                "suwayomi-server-token=${tokens.accessToken}; Path=${ServerSubpath.maybeAddAsPrefix("/")}; HttpOnly; SameSite=Lax" +
                    if (isHttps(ctx)) "; Secure" else "",
            )
            ctx.header("Location", redirect)
            throw RedirectResponse(HttpStatus.SEE_OTHER)
        }

        defineExceptionHandlers()
    }

    // Either the servlet's own TLS flag or a trusted reverse proxy's scheme hint
    private fun isHttps(ctx: Context): Boolean = ctx.req().isSecure || ctx.header("X-Forwarded-Proto") == "https"

    /**
     * CSRF backstop for cookie-authenticated unsafe requests (UI_LOGIN/OIDC).
     *
     * The JWT session cookie suwayomi-server-token is SameSite=Lax (it must be, to survive
     * the IdP redirect back), so a cross-site <form> POST ships the cookie and reaches
     * GraphQL mutations. CORS with allowCredentials=false stops the response from being
     * read, but the mutation still executes ("blind" CSRF). This guard closes that:
     *
     * - PASS when a same-origin/same-site indicator matches: Origin header whose authority
     *   equals the request's Host, or Sec-Fetch-Site in {same-origin, same-site, none}.
     * - PASS (legacy fallback) when Origin and Sec-Fetch-Site are both absent and the
     *   Referer's authority matches Host - covers older/privacy-hardened browsers that
     *   strip modern headers but keep Referer.
     * - FAIL (403) otherwise: cross-site Origin, cross-site Sec-Fetch-Site, or all
     *   indicators absent at once (a stripped-header browser fingerprint that no
     *   legitimate client shares with the WebUI, which always sends Origin/Sec-Fetch).
     *
     * Only engages in UI_LOGIN/OIDC modes, only for unsafe methods, and never for requests
     * presenting an Authorization header or Basic credentials (reader apps/PATs are native
     * clients that don't send Origin at all). Authority comparison rather than full-origin:
     * behind a reverse proxy the servlet sees the internal scheme/port, so comparing
     * scheme+host+port would reject every legitimate request; Host-vs-Origin-authority
     * stays valid across the proxy hop.
     *
     * Declared at object level (not as a local in defineCore()): local functions must be
     * declared before their call site within the same body, and beforeMatched sits above
     * the OIDC handlers where a local would have landed - forward references don't resolve.
     */
    private fun enforceSameOriginForCookieAuth(ctx: Context) {
        val authMode = serverConfig.authMode.value
        if (authMode != AuthMode.UI_LOGIN && authMode != AuthMode.OIDC) {
            return
        }
        if (ctx.method() == HandlerType.OPTIONS || ctx.method() == HandlerType.GET ||
            ctx.method() == HandlerType.HEAD
        ) {
            return
        }
        if (ctx.header(Header.AUTHORIZATION) != null || ctx.basicAuthCredentials() != null) {
            return
        }
        if (ctx.cookie("suwayomi-server-token") == null) {
            return
        }

        // ctx.host() is nullable in Javalin 7 (per redirectUri below) - serverName is guaranteed non-null
        val hostAuthority = normalizeAuthority(ctx.host() ?: ctx.req().serverName)
        val origin = ctx.header("Origin")
        val secFetchSite = ctx.header("Sec-Fetch-Site")
        val referer = ctx.header("Referer")

        val sameOriginByHeader = origin != null && normalizeAuthority(origin) == hostAuthority
        val sameOriginBySecFetch =
            secFetchSite != null &&
                (secFetchSite == "same-origin" || secFetchSite == "same-site" || secFetchSite == "none")
        val sameOriginByReferer =
            origin == null && secFetchSite == null && referer != null &&
                run {
                    val authority = try { URI(referer).authority ?: "" } catch (e: Exception) { null }
                    authority != null && normalizeAuthority(authority) == hostAuthority
                }

        if (!sameOriginByHeader && !sameOriginBySecFetch && !sameOriginByReferer) {
            logger.warn {
                "Blocked cross-site cookie-authenticated ${ctx.method()} to ${ctx.path()} " +
                    "(origin=$origin secFetchSite=$secFetchSite referer=$referer)"
            }
            ctx.status(HttpStatus.FORBIDDEN)
            throw ForbiddenException()
        }
    }

    /**
     * Strips a trailing/default port (":80", ":443") and lowercases an origin or
     * Host-style authority string for comparison. Browsers omit default ports in the
     * Origin header; Host may or may not carry them, and both spellings must compare equal.
     */
    private fun normalizeAuthority(authority: String): String {
        val trimmed = authority.trim().removePrefix("https://").removePrefix("http://").trimEnd('/')
        val lowered = trimmed.lowercase(Locale.US)
        return when {
            lowered.endsWith(":80") && lowered.startsWith("http:") -> lowered.removeSuffix(":80")
            lowered.endsWith(":443") && lowered.startsWith("https:") -> lowered.removeSuffix(":443")
            lowered.endsWith(":80") -> lowered.removeSuffix(":80")
            lowered.endsWith(":443") -> lowered.removeSuffix(":443")
            else -> lowered
        }
    }

    /**
     * Only absolute-path-relative targets ("/...", but not "//...") are accepted.
     * Backslashes and control characters are rejected: browsers treat "\" like "/"
     * inside URLs, so "/\evil.com" would otherwise become an open redirect to
     * evil.com. Anything suspicious silently falls back to the UI root.
     */
    private fun safeRelativeRedirect(param: String?): String {
        val fallback = ServerSubpath.maybeAddAsPrefix("/")
        val candidate = param ?: return fallback
        if (!candidate.startsWith("/") || candidate.startsWith("//")) return fallback
        if (candidate.any { it == '\\' || it.code < 0x20 || it.code == 0x7F }) return fallback
        return candidate
    }

    /**
     * The callback URL must come from configuration: deriving it from request
     * headers lets an attacker poison the authorization redirect_uri via a forged
     * Host/X-Forwarded-* header. Header derivation remains available behind an
     * explicit opt-in for unit tests and local development, where no reverse
     * proxy normalizes those headers.
     */
    private fun redirectUri(ctx: Context): String {
        val configured = serverConfig.oidcRedirectUri.value.trim()
        if (configured.isNotBlank()) {
            return configured
        }

        if (serverConfig.oidcDeriveRedirectFromHeaders.value) {
            val scheme = ctx.header("X-Forwarded-Proto") ?: "http"
            // req().serverName is guaranteed non-null; ctx.host() is nullable in Javalin 7
            val host = ctx.header("X-Forwarded-Host") ?: ctx.host() ?: ctx.req().serverName
            val prefix = ServerSubpath.maybeAddAsPrefix("/api/v1/oidc/callback")
            return "$scheme://" + host.removeSuffix("/") + prefix
        }

        throw IllegalStateException(
            "server.oidcRedirectUri must be configured when authMode is oidc " +
                "(or set oidcDeriveRedirectFromHeaders = true for tests/development)",
        )
    }

    fun RoutesConfig.defineExceptionHandlers() {
        exception(NullPointerException::class.java) { e, ctx ->
            logger.error(e) { "NullPointerException while handling the request" }
            ctx.status(404)
        }
        exception(NoSuchElementException::class.java) { e, ctx ->
            logger.error(e) { "NoSuchElementException while handling the request" }
            ctx.status(404)
        }
        exception(IOException::class.java) { e, ctx ->
            if (e.isHostUnreachable()) {
                // A source host being down isn't a server fault
                logger.warn { "Source host unreachable while handling ${ctx.path()}: ${e.message}" }
                ctx.sourceFailed(e.message)
                return@exception
            }

            logger.error(e) { "IOException while handling the request" }
            ctx.status(500)
            ctx.result(e.message ?: "Internal Server Error")
        }

        exception(HttpException::class.java) { e, ctx ->
            // A source error isn't a server fault, and its stack trace only shows obfuscated extension code
            logger.warn { "Source answered HTTP ${e.code} while handling ${ctx.path()}" }
            ctx.sourceFailed(e.message)
        }

        exception(IllegalArgumentException::class.java) { e, ctx ->
            logger.error(e) { "IllegalArgumentException while handling the request" }
            ctx.status(400)
            ctx.result(e.message ?: "Bad Request")
        }

        exception(UnauthorizedException::class.java) { e, ctx ->
            logger.error(e) { "UnauthorizedException while handling the request" }
            ctx.status(HttpStatus.UNAUTHORIZED)
            ctx.result(e.message ?: "Unauthorized")
        }

        exception(ForbiddenException::class.java) { e, ctx ->
            logger.error(e) { "ForbiddenException while handling the request" }
            ctx.status(HttpStatus.FORBIDDEN)
            ctx.result(e.message ?: "Forbidden")
        }

        exception(ServletException::class.java) { e, ctx ->
            logger.error(e) { "Jakarta Exception while handling the request" }
            val rootCause = e.rootCause
            if (rootCause is JettyHttpException) {
                ctx.status(rootCause.code)
                ctx.result(rootCause.reason ?: "Forbidden")
            } else {
                ctx.status(500)
            }
        }
    }

    // private fun getOpenApiOptions(): OpenApiOptions {
    //     val applicationInfo =
    //         Info().apply {
    //             version("1.0")
    //             description("Suwayomi-Server Api")
    //         }
    //     return OpenApiOptions(applicationInfo).apply {
    //         path("/api/openapi.json")
    //         swagger(
    //             SwaggerOptions("/api/swagger-ui").apply {
    //                 title("Suwayomi-Server Swagger Documentation")
    //             },
    //         )
    //     }
    // }

    sealed class Attribute<T : Any>(
        val name: String,
    ) {
        data object TachideskUser : Attribute<UserType>("user")

        data object TachideskBasic : Attribute<Boolean>("basicAuthValid")
    }

    // 424 rather than 502: clients and proxies read 502 to 504 as the server being down
    private fun Context.sourceFailed(message: String?) {
        status(HttpStatus.FAILED_DEPENDENCY)
        result(message ?: "Source request failed")
    }

    private fun <T : Any> Context.setAttribute(
        attribute: Attribute<T>,
        value: T,
    ) {
        attribute(attribute.name, value)
    }

    private fun <T : Any> WsContext.setAttribute(
        attribute: Attribute<T>,
        value: T,
    ) {
        attribute(attribute.name, value)
    }

    fun <T : Any> Context.getAttribute(attribute: Attribute<T>): T = attribute(attribute.name)!!

    fun <T : Any> WsContext.getAttribute(attribute: Attribute<T>): T = attribute(attribute.name)!!

    fun <T : Any> WsContext.getAttributeOrSet(
        attribute: Attribute<T>,
        replaceIf: (T) -> Boolean = { false },
        set: () -> T,
    ): T {
        var item: T? = attribute(attribute.name)

        if (item != null && replaceIf(item)) {
            item = null
        }

        return item ?: set().also { setAttribute(attribute, it) }
    }

    fun getIPv4Addresses(): List<String> =
        NetworkInterface
            .getNetworkInterfaces()
            .asSequence()
            .flatMap { networkInterface ->
                if (!networkInterface.isUp || networkInterface.isLoopback) {
                    return@flatMap emptySequence()
                }

                networkInterface.inetAddresses
                    .asSequence()
                    .filterIsInstance<Inet4Address>()
                    .map { address -> address.hostAddress }
            }.toList()
}
