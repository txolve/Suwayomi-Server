package suwayomi.tachidesk.server.user

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.jdbc.insertAndGetId
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import org.jetbrains.exposed.v1.jdbc.update
import suwayomi.tachidesk.global.impl.util.Bcrypt
import suwayomi.tachidesk.global.model.table.AppPasswordTable
import java.security.SecureRandom
import java.util.concurrent.Semaphore
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * App Passwords ("personal access tokens"): per-account credentials that reader apps
 * (Mihon/KOReader/etc.) present via Basic auth (password = the token) or a Bearer token,
 * mainly for OIDC mode where the browser flow doesn't apply to native apps.
 *
 * Token format: `suwayomi_pat_<prefix>_<secret>`.
 * - PREFIX: 8-char random, stored in the clear, the O(1) lookup key (bcrypt cannot be
 *   reverse-looked from plaintext, so the plaintext carries its own index).
 * - SECRET: 43 chars of base64url (256-bit), bcrypt-hashed via [AppPasswordTable.tokenHash].
 * - The plaintext is returned to the user exactly once at creation and never stored.
 */
object AppPasswordService {
    private val secureRandom = SecureRandom()

    // DoS backstop: bcrypt verification is CPU-expensive (~100ms at cost 12) and runs
    // on Jetty handler threads. With a known token prefix (leaked from proxy logs when
    // tokens ride ?token=), an attacker could burn every core with garbage secrets.
    // tryAcquire instead of acquire: excess attempts fail closed as failed auth rather
    // than queueing and pinning handler threads, so legit traffic degrades gracefully.
    private val BCRYPT_PERMITS = maxOf(2, Runtime.getRuntime().availableProcessors() - 1)
    private val bcryptSemaphore = Semaphore(BCRYPT_PERMITS, true)

    // Deliberately alphanumeric-only: "_" is the token delimiter, so base64url's
    // inclusion of "_" in prefix or secret would corrupt token parsing.
    private const val ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

    private const val TOKEN_PREFIX_LENGTH = 8
    private const val SECRET_LENGTH_CHARS = 43

    /** Prefix every app-password token starts with (public: the auth layer routes on it). */
    const val TOKEN_FORMAT_PREFIX = "suwayomi_pat_"

    data class IssuedAppPassword(
        val token: String,
        val id: Int,
        val name: String,
        val createdAt: Long,
    )

    data class AppPasswordInfo(
        val id: Int,
        val name: String,
        val userId: Int,
        val createdAt: Long,
        val lastUsedAt: Long?,
        val revoked: Boolean,
    )

    private fun now(): Instant = Clock.System.now()

    /**
     * Attempts to reserve one of the [bcryptSemaphore] permits before running the
     * CPU-expensive bcrypt comparison. Fail-closed: returns false (auth fails) when all
     * permits are busy, so a garbage-token flood saturates to fast rejections instead
     * of accumulating hundreds of queued ~100ms bcrypt jobs on handler threads.
     */
    private fun bcryptGateAttempt(): Boolean = bcryptSemaphore.tryAcquire()

    private fun generateRandomString(length: Int): String {
        require(length > 0)
        // Alphanumeric only (no base64url "-"/"_"): the token delimiter is "_",
        // so the alphabet must exclude it. 62^43 ~ 2^255 bits of entropy.
        return buildString {
            repeat(length) {
                append(ALPHABET[secureRandom.nextInt(ALPHABET.length)])
            }
        }
    }

    /**
     * Extracts the selector (prefix) from a presented token, or null if the format is wrong.
     */
    private fun extractPrefix(token: String): String? {
        val parts = token.split("_")
        if (parts.size != 4 || parts[0] != "suwayomi" || parts[1] != "pat" || parts[2].length != TOKEN_PREFIX_LENGTH) {
            return null
        }
        return parts[2]
    }

    /**
     * Creates a new app password bound to [userId]. Returns the plaintext token, which is
     * never stored or returned again after this call.
     */
    fun create(
        userId: Int,
        tokenName: String,
    ): IssuedAppPassword =
        transaction {
            require(tokenName.isNotBlank()) { "Name cannot be blank" }
            require(tokenName.length <= 255) { "Name too long" }

            val tokenPrefix = generateRandomString(TOKEN_PREFIX_LENGTH)
            val secret = generateRandomString(SECRET_LENGTH_CHARS)
            val token = "${TOKEN_FORMAT_PREFIX}${tokenPrefix}_$secret"

            val nowEpoch = now().epochSeconds

            val id =
                AppPasswordTable
                    .insertAndGetId {
                        // NOTE: columns must be qualified here - a bare name like
                        // tokenPrefix resolves to the LOCAL val (locals shadow the
                        // table receiver), which the compiler reports as
                        // "String where Column expected"
                        it[AppPasswordTable.user] = userId
                        it[AppPasswordTable.tokenPrefix] = tokenPrefix
                        it[AppPasswordTable.tokenHash] = Bcrypt.encryptPassword(token)
                        it[AppPasswordTable.createdAt] = nowEpoch
                        it[AppPasswordTable.name] = tokenName
                    }.value

            IssuedAppPassword(
                token = token,
                id = id,
                name = tokenName,
                createdAt = nowEpoch,
            )
        }

    /**
     * Verifies a presented app password. Lookup is O(1) by prefix; only the matching row's
     * hash is bcrypt-compared. Updates LAST_USED_AT on success (best-effort, failure tolerated).
     *
     * @return the owning userId, or null when the token is unknown/revoked/wrong.
     */
    fun verify(token: String): Int? {
        val prefix = extractPrefix(token) ?: return null

        val row =
            transaction {
                AppPasswordTable
                    .selectAll()
                    .where { AppPasswordTable.tokenPrefix eq prefix }
                    .firstOrNull()
            } ?: return null

        // SECURITY ORDER: bcrypt hash verification BEFORE the revoked check. Checking
        // revoked first created a timing oracle (fast rejection vs full-cost bcrypt),
        // letting an attacker distinguish revoked tokens from live ones by latency.
        // The hash check below is the expensive gate; only after paying it do we honor
        // the revoked flag. Both the semaphore gate and the null-on-no-permit return
        // are fail-closed: under bcrypt-flood stress, excess attempts look like failed
        // auth rather than queueing and pinning Jetty handler threads.
        val hash = row[AppPasswordTable.tokenHash]
        if (!bcryptGateAttempt()) {
            return null
        }
        val hashMatches =
            try {
                Bcrypt.verify(hash, token)
            } finally {
                bcryptSemaphore.release()
            }
        if (!hashMatches || row[AppPasswordTable.revoked]) {
            return null
        }
        try {
            transaction {
                AppPasswordTable
                    .update({ AppPasswordTable.id eq row[AppPasswordTable.id] }) {
                        it[lastUsedAt] = now().epochSeconds
                    }
            }
        } catch (_: Exception) {
            // last-used tracking is informational; never fail auth on it
        }

        return row[AppPasswordTable.user].value
    }

    /**
     * Lists a user's app passwords. Never returns hashes or the plaintext secret.
     */
    fun list(
        userId: Int,
        includeRevoked: Boolean = false,
    ): List<AppPasswordInfo> =
        transaction {
            val predicate =
                if (includeRevoked) {
                    AppPasswordTable.user eq userId
                } else {
                    (AppPasswordTable.user eq userId) and (AppPasswordTable.revoked eq false)
                }

            AppPasswordTable
                .selectAll()
                .where { predicate }
                .map { row ->
                    AppPasswordInfo(
                        id = row[AppPasswordTable.id].value,
                        name = row[AppPasswordTable.name],
                        userId = row[AppPasswordTable.user].value,
                        createdAt = row[AppPasswordTable.createdAt],
                        lastUsedAt = row[AppPasswordTable.lastUsedAt],
                        revoked = row[AppPasswordTable.revoked],
                    )
                }
        }

    /**
     * Revokes (soft-deletes) an app password. Only the owner or an admin may revoke.
     * Revoked rows stay for audit; list() filters them out by default.
     */
    fun revoke(
        id: Int,
        revokerId: Int,
        isAdmin: Boolean,
    ) {
        transaction {
            val row =
                AppPasswordTable
                    .selectAll()
                    .where { AppPasswordTable.id eq id }
                    .firstOrNull()
                    ?: throw IllegalArgumentException("App password not found")

            val ownerId = row[AppPasswordTable.user].value
            require(isAdmin || ownerId == revokerId) { "Not permitted to revoke this app password" }

            AppPasswordTable
                .update({ AppPasswordTable.id eq id }) {
                    it[revoked] = true
                }
        }
    }
}
