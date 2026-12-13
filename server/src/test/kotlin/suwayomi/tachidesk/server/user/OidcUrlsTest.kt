package suwayomi.tachidesk.server.user

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Regression tests for the OIDC URL contracts, extracted into OidcUrls after
 * two live incidents (see that file's doc comment):
 *
 * 1. Trailing-slash normalization of the issuer broke id_token verification
 *    ("iss value doesn't match") because Authentik signs with the slash.
 * 2. Blind discovery-URL joining produced a double slash and a 404 when the
 *    issuer was (correctly) configured with the trailing slash.
 *
 * These tests pin the exact-string contracts so neither can regress through
 * a "helpful" cleanup again.
 */
class OidcUrlsTest {
    private val issuerWithSlash = "https://auth.example.com/application/o/suwayomi/"
    private val issuerWithoutSlash = "https://auth.example.com/application/o/suwayomi"

    // ------------------------------------------------------------------
    // parseIssuer: exact match is the contract; no normalization allowed
    // ------------------------------------------------------------------

    @Test
    fun parseIssuerRetainsTrailingSlash() {
        assertEquals(issuerWithSlash, OidcUrls.parseIssuer(issuerWithSlash))
    }

    @Test
    fun parseIssuerDoesNotAddTrailingSlash() {
        // A slash-less issuer stays slash-less: adding one would break providers
        // that genuinely advertise without it. Exact match cuts both ways.
        assertEquals(issuerWithoutSlash, OidcUrls.parseIssuer(issuerWithoutSlash))
    }

    @Test
    fun parseIssuerTrimsSurroundingWhitespaceOnly() {
        assertEquals(issuerWithSlash, OidcUrls.parseIssuer("  $issuerWithSlash \n"))
    }

    @Test
    fun parseIssuerRejectsBlankConfiguration() {
        assertFailsWith<IllegalArgumentException> { OidcUrls.parseIssuer("   ") }
        assertFailsWith<IllegalArgumentException> { OidcUrls.parseIssuer("") }
    }

    // ------------------------------------------------------------------
    // discoveryUrl: strip the slash ONLY for the join
    // ------------------------------------------------------------------

    @Test
    fun discoveryUrlJoinsWithoutDoubleSlashWhenIssuerHasTrailingSlash() {
        // The incident: "suwayomi/" + "/.well-known/..." -> 404
        assertEquals(
            "https://auth.example.com/application/o/suwayomi/.well-known/openid-configuration",
            OidcUrls.discoveryUrl(issuerWithSlash),
        )
    }

    @Test
    fun discoveryUrlHandlesSlashLessIssuer() {
        assertEquals(
            "https://auth.example.com/application/o/suwayomi/.well-known/openid-configuration",
            OidcUrls.discoveryUrl(issuerWithoutSlash),
        )
    }

    @Test
    fun discoveryUrlIsStableForBothIssuerForms() {
        // However the issuer is configured, discovery must land on ONE URL:
        // providers that redirect or 404 on double slashes would break one form.
        assertEquals(
            OidcUrls.discoveryUrl(issuerWithSlash),
            OidcUrls.discoveryUrl(issuerWithoutSlash),
        )
    }

    // ------------------------------------------------------------------
    // safeRelativeRedirect: open-redirect defense, hardened table
    // ------------------------------------------------------------------

    private fun safe(param: String?): String = OidcUrls.safeRelativeRedirect(param, "/")

    @Test
    fun safeRelativeRedirectAcceptsSimpleRelativePaths() {
        assertEquals("/", safe(null))
        assertEquals("/", safe("/"))
        assertEquals("/ui", safe("/ui"))
        assertEquals("/some/deep/path?q=1", safe("/some/deep/path?q=1"))
    }

    @Test
    fun safeRelativeRedirectRejectsAbsoluteUrls() {
        assertEquals("/", safe("https://evil.com"))
        assertEquals("/", safe("//evil.com")) // protocol-relative
        assertEquals("/", safe("http://evil.com/x"))
    }

    @Test
    fun safeRelativeRedirectRejectsBackslashBypass() {
        // Browsers treat "\" like "/": "/\evil.com" would navigate to evil.com.
        // Incident class: the URI-based check used upstream passed this input.
        assertEquals("/", safe("/\\evil.com"))
        assertEquals("/", safe("/\\/\\evil.com"))
    }

    @Test
    fun safeRelativeRedirectRejectsControlCharacters() {
        assertEquals("/", safe("/a\u0000b")) // NUL
        assertEquals("/", safe("/a\u000Ab")) // LF: also a log/CRJ vector
        assertEquals("/", safe("/a\u007Fb")) // DEL
        assertEquals("/", safe("/a\u001Fb")) // US
    }

    @Test
    fun safeRelativeRedirectRejectsNonSlashLeadingCharacters() {
        assertEquals("/", safe("relative/path"))
        assertEquals("/", safe(""))
        assertEquals("/", safe("javascript:alert(1)"))
        assertEquals("/", safe(" javascript:alert(1)"))
    }

    @Test
    fun safeRelativeRedirectRespectsCallerFallback() {
        // With a webUI subpath configured, rejected inputs fall back to the
        // caller-provided root, not the bare "/". Valid relative paths pass
        // through UNCHANGED - the fallback is a rejection path, not a prefix:
        // a legitimate "/x" belongs to the server's own path space regardless
        // of what the UI root is.
        assertEquals("/manga", OidcUrls.safeRelativeRedirect("https://evil.com", "/manga"))
        assertEquals("/manga", OidcUrls.safeRelativeRedirect(null, "/manga"))
        assertEquals("/x", OidcUrls.safeRelativeRedirect("/x", "/manga"))
    }

    // ------------------------------------------------------------------
    // resolveRedirectUri: precedence and the derivation opt-in
    // ------------------------------------------------------------------

    @Test
    fun resolveRedirectUriConfiguredValueWinsEvenWhenDerivationEnabled() {
        assertEquals(
            "https://manga.example.com/api/v1/oidc/callback",
            OidcUrls.resolveRedirectUri(
                configured = "https://manga.example.com/api/v1/oidc/callback",
                deriveEnabled = true,
                deriveFromHeaders = { "https://derived.example.com/api/v1/oidc/callback" },
            ),
        )
    }

    @Test
    fun resolveRedirectUriFallsBackToDerivationWhenOptedIn() {
        assertEquals(
            "https://derived.example.com/api/v1/oidc/callback",
            OidcUrls.resolveRedirectUri(
                configured = "   ",
                deriveEnabled = true,
                deriveFromHeaders = { "https://derived.example.com/api/v1/oidc/callback" },
            ),
        )
    }

    @Test
    fun resolveRedirectUriThrowsWhenUnconfiguredAndDerivationDisabled() {
        // Production posture: explicit URI required, host poisoning impossible.
        val error =
            assertFailsWith<IllegalStateException> {
                OidcUrls.resolveRedirectUri(configured = "", deriveEnabled = false, deriveFromHeaders = { "unused" })
            }
        assertTrue(error.message!!.contains("oidcRedirectUri"))
    }

    @Test
    fun resolveRedirectUriThrowsEvenWithHeadersPresentWhenNotOptedIn() {
        // Headers on the request mean nothing without the explicit opt-in flag.
        assertFailsWith<IllegalStateException> {
            OidcUrls.resolveRedirectUri(configured = "", deriveEnabled = false, deriveFromHeaders = { "ignored" })
        }
    }

    // ------------------------------------------------------------------
    // The end-to-end string contract that ties both incidents together:
    // whatever parseIssuer returns must verify claims, and whatever
    // discoveryUrl builds must fetch. Both accept BOTH config forms.
    // ------------------------------------------------------------------

    @Test
    fun issuerAndDiscoveryAreConsistentForBothConfigForms() {
        for (raw in listOf(issuerWithSlash, issuerWithoutSlash)) {
            val parsed = OidcUrls.parseIssuer(raw)
            // parseIssuer is an exact match, so the id_token iss must equal it
            // verbatim. The discovery URL, built from the same parsed value,
            // is the single canonical fetch location.
            assertEquals(raw.trim(), parsed)
            assertEquals(
                "https://auth.example.com/application/o/suwayomi/.well-known/openid-configuration",
                OidcUrls.discoveryUrl(parsed),
            )
        }
    }
}
