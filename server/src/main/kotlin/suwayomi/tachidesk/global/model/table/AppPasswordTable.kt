package suwayomi.tachidesk.global.model.table

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.dao.id.IntIdTable

/**
 * App Passwords ("personal access tokens"): per-account credentials that
 * reader apps present via Basic auth (password = the token) or a Bearer
 * token. Selector/verifier scheme: [tokenPrefix] is the O(1) lookup key
 * stored in the clear, [tokenHash] is the bcrypt hash of the FULL token
 * (suwayomi_pat_<prefix>_<secret>, 65 chars - under bcrypt's 72-byte limit).
 * The full plaintext (`suwayomi_pat_<prefix>_<secret>`) is shown to the
 * user exactly once at creation and never stored.
 */
object AppPasswordTable : IntIdTable() {
    val user = reference("user_id", UserAccountTable.id, ReferenceOption.CASCADE)
    val name = varchar("name", 255)
    val tokenPrefix = varchar("token_prefix", 16).uniqueIndex()
    val tokenHash = varchar("token_hash", 90)
    val createdAt = long("created_at").default(0)
    val lastUsedAt = long("last_used_at").nullable()
    val revoked = bool("revoked").default(false)
}
