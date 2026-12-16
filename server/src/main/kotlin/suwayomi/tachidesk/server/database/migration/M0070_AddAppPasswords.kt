package suwayomi.tachidesk.server.database.migration

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import de.neonew.exposed.migrations.Migration
import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.dao.id.IntIdTable
import org.jetbrains.exposed.v1.jdbc.SchemaUtils
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import org.jetbrains.exposed.v1.jdbc.vendors.currentDialectMetadata

/**
 * App Passwords ("personal access tokens"): per-account credentials that
 * reader apps (Mihon/KOReader/etc.) present via Basic auth or a Bearer
 * token, for use in OIDC mode where the browser flow doesn't apply.
 *
 * Token format: suwayomi_pat_<prefix>_<secret>. The PREFIX (~8 chars) is
 * the O(1) lookup key stored in the clear; SECRET is bcrypt-hashed. The
 * plaintext is shown to the user exactly once and never stored.
 *
 * Table DDL follows the M0066 pattern: an Exposed table object +
 * SchemaUtils.createStatements, which emits dialect-correct SQL for both
 * H2 and PostgreSQL (handwritten AUTO_INCREMENT DDL broke PostgreSQL).
 */
@Suppress("ClassName", "unused")
class M0070_AddAppPasswords : Migration() {
    private object AppPasswordTable : IntIdTable() {
        val user = reference("user_id", UserAccountTable, ReferenceOption.CASCADE)
        val name = varchar("name", 255)
        val tokenPrefix = varchar("token_prefix", 16).uniqueIndex()
        val tokenHash = varchar("token_hash", 90)
        val createdAt = long("created_at").default(0)
        val lastUsedAt = long("last_used_at").nullable()
        val revoked = bool("revoked").default(false)
    }

    private object UserAccountTable : IntIdTable()

    override fun run() {
        with(TransactionManager.current()) {
            SchemaUtils
                .createStatements(AppPasswordTable)
                .forEach { exec(it) }
            currentDialectMetadata.resetCaches()
        }
    }
}
