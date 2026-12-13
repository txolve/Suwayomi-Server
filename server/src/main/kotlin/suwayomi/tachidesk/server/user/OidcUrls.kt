package suwayomi.tachidesk.server.user

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Pure URL-handling helpers for the OIDC flow.
 *
 * Extracted from OidcClient and JavalinSetup so their exact-string contracts
 * can be unit tested without the config singleton or a live HTTP stack. Two
 * live incidents motivated this: a trailing-slash normalization in the issuer
 * broke claim verification, and a blind discovery-URL join produced a double
 * slash. Both were invisible to compile checks and CI smoke tests.
 */
object OidcUrls {
    /**
     * The issuer must match the id_token's `iss` claim EXACTLY, trailing slash
     * included - Authentik (and most providers) advertise and sign with a
     * trailing slash (".../application/o/<slug>/"). Only surrounding whitespace
     * is trimmed; the slash is NEVER normalized. A mismatch here fails token
     * verification with a confusing "iss value doesn't match" error.
     */
    fun parseIssuer(raw: String): String {
        val issuer = raw.trim()
        require(issuer.isNotBlank()) { "server.oidcIssuer is not configured" }
        return issuer
    }

    /**
     * Path-join the discovery document URL. The trailing slash IS stripped
     * here - but only for the join, because the issuer used for claim
     * verification (see parseIssuer) must retain it. Blind concatenation with
     * a trailing-slashed issuer yields ".../suwayomi//.well-known/..." -> 404.
     */
    fun discoveryUrl(issuer: String): String = issuer.trim().trimEnd('/') + "/.well-known/openid-configuration"

    /**
     * Only absolute-path-relative targets ("/...", but not "//...") are
     * accepted. Backslashes and control characters are rejected: browsers
     * treat "\" like "/" inside URLs, so "/\evil.com" would otherwise become
     * an open redirect to evil.com. Anything suspicious silently falls back
     * to the caller-provided UI root.
     */
    fun safeRelativeRedirect(
        param: String?,
        fallback: String,
    ): String {
        val candidate = param ?: return fallback
        if (!candidate.startsWith("/") || candidate.startsWith("//")) return fallback
        if (candidate.any { it == '\\' || it.code < 0x20 || it.code == 0x7F }) return fallback
        return candidate
    }

    /**
     * Redirect-URI precedence: explicit configuration always wins; header
     * derivation is an explicit opt-in for unit tests and local development,
     * since deriving from request headers allows Host/X-Forwarded-* poisoning
     * when no reverse proxy normalizes them; neither available is a
     * configuration error.
     */
    fun resolveRedirectUri(
        configured: String,
        deriveEnabled: Boolean,
        deriveFromHeaders: () -> String,
    ): String {
        val value = configured.trim()
        if (value.isNotBlank()) {
            return value
        }
        if (deriveEnabled) {
            return deriveFromHeaders()
        }
        throw IllegalStateException(
            "server.oidcRedirectUri must be configured when authMode is oidc " +
                "(or set oidcDeriveRedirectFromHeaders = true for tests/development)",
        )
    }
}
