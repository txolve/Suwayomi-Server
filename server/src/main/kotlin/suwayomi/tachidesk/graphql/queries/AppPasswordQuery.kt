/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

package suwayomi.tachidesk.graphql.queries

import com.expediagroup.graphql.generator.annotations.GraphQLIgnore
import suwayomi.tachidesk.graphql.directives.RequireAuth
import suwayomi.tachidesk.server.user.AppPasswordService

class AppPasswordQuery {
    data class AppPasswordType(
        val id: Int,
        val name: String,
        val createdAt: Long,
        val lastUsedAt: Long?,
        val revoked: Boolean,
    )

    @RequireAuth
    fun appPasswords(
        @GraphQLIgnore
        userId: Int,
        includeRevoked: Boolean? = null,
    ): List<AppPasswordType> =
        AppPasswordService.list(userId, includeRevoked ?: false).map {
            AppPasswordType(
                id = it.id,
                name = it.name,
                createdAt = it.createdAt,
                lastUsedAt = it.lastUsedAt,
                revoked = it.revoked,
            )
        }
}
