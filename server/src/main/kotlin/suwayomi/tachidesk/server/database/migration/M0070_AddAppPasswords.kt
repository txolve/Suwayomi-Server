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
 * App Passwords ("personal access tokens"): per-account credentials that
 * reader apps (Mihon/KOReader/etc.) present via Basic auth or a Bearer
 * token, for use in OIDC mode where the browser flow doesn't apply.
 *
 * Token format: suwayomi_pat_<prefix>_<secret>. The PREFIX (~8 chars) is
 * the O(1) lookup key stored in the clear; SECRET is bcrypt-hashed. The
 * plaintext is shown to the user exactly once and never stored.
 */
@Suppress("ClassName", "unused")
class M0070_AddAppPasswords : Migration() {
    // NOTE: toSqlName() needs a live transaction - never run it in a field
    // initializer (migration runner instantiates all classes first; see M0069).
    override fun run() {
        with(TransactionManager.current()) {
            val userAccountTable = "USERACCOUNT".toSqlName()

            @Language("SQL")
            val sql =
                """
                CREATE TABLE IF NOT EXISTS APPPASSWORD (
                    ID INT NOT NULL AUTO_INCREMENT,
                    USER_ID INT NOT NULL,
                    NAME VARCHAR(255) NOT NULL,
                    TOKEN_PREFIX VARCHAR(16) NOT NULL,
                    TOKEN_HASH VARCHAR(90) NOT NULL,
                    CREATED_AT BIGINT NOT NULL DEFAULT 0,
                    LAST_USED_AT BIGINT,
                    REVOKED BOOLEAN NOT NULL DEFAULT FALSE,
                    CONSTRAINT PK_APPPASSWORD PRIMARY KEY (ID),
                    CONSTRAINT FK_APPPASSWORD_USER
                        FOREIGN KEY (USER_ID) REFERENCES $userAccountTable(ID)
                        ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS IX_APPPASSWORD_USER
                    ON APPPASSWORD(USER_ID);
                CREATE UNIQUE INDEX IF NOT EXISTS UX_APPPASSWORD_PREFIX
                    ON APPPASSWORD(TOKEN_PREFIX);
                """.trimIndent()

            exec(sql)
            currentDialectMetadata.resetCaches()
        }
    }
}
