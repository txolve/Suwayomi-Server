package suwayomi.tachidesk.server.database.migration

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import de.neonew.exposed.migrations.Migration
import org.intellij.lang.annotations.Language
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import org.jetbrains.exposed.v1.jdbc.vendors.currentDialectMetadata
import suwayomi.tachidesk.server.database.migration.helpers.toSqlName

/**
 * Links accounts provisioned via OIDC SSO to an IdP subject claim.
 *
 * OIDC_SUBJECT is NULL for local-only accounts; H2 and PostgreSQL both
 * exempt NULLs from unique indexes, so those accounts coexist. Subject
 * claims are opaque, IdP-defined strings, hence VARCHAR(190) rather than
 * something tight like the username column.
 */
@Suppress("ClassName", "unused")
class M0069_AddOidcSubject : Migration() {
    // NOTE: toSqlName() needs a live transaction (it consults the DB's identifier
    // manager), so it must not run in a field initializer: the migration runner
    // reflectively instantiates all migrations before opening a transaction
    // (M0066 does the same via its lazily-instantiated inner class).
    override fun run() {
        with(TransactionManager.current()) {
            val userAccountTable = "USERACCOUNT".toSqlName()

            @Language("SQL")
            val sql =
                """
                ALTER TABLE $userAccountTable
                    ADD COLUMN IF NOT EXISTS OIDC_SUBJECT VARCHAR(190);

                CREATE UNIQUE INDEX IF NOT EXISTS UX_USERACCOUNT_OIDC_SUBJECT
                    ON $userAccountTable(OIDC_SUBJECT);
                """.trimIndent()

            exec(sql)
            currentDialectMetadata.resetCaches()
        }
    }
}
