/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

package suwayomi.tachidesk.graphql.mutations

import com.expediagroup.graphql.generator.annotations.GraphQLIgnore
import suwayomi.tachidesk.graphql.directives.RequireAuth
import suwayomi.tachidesk.graphql.queries.AppPasswordQuery
import suwayomi.tachidesk.server.user.AppPasswordService
import suwayomi.tachidesk.server.user.UserRole

class AppPasswordMutation {
    data class CreateAppPasswordInput(
        val clientMutationId: String? = null,
        /** User-assigned label, e.g. "Mihon on Pixel" */
        val name: String,
    )

    data class CreateAppPasswordPayload(
        val clientMutationId: String?,
        val appPassword: AppPasswordQuery.AppPasswordType,
        /**
         * The full token, e.g. "suwayomi_pat_<prefix>_<secret>".
         * Returned EXACTLY ONCE at creation; never retrievable afterwards.
         */
        val token: String,
    )

    @RequireAuth
    fun createAppPassword(
        @GraphQLIgnore
        userId: Int,
        input: CreateAppPasswordInput,
    ): CreateAppPasswordPayload {
        val issued = AppPasswordService.create(userId, input.name)

        return CreateAppPasswordPayload(
            clientMutationId = input.clientMutationId,
            appPassword =
                AppPasswordQuery.AppPasswordType(
                    id = issued.id,
                    name = issued.name,
                    createdAt = issued.createdAt,
                    lastUsedAt = null,
                    revoked = false,
                ),
            token = issued.token,
        )
    }

    data class RevokeAppPasswordInput(
        val clientMutationId: String? = null,
        val id: Int,
    )

    data class RevokeAppPasswordPayload(
        val clientMutationId: String?,
        /** The caller's own current app passwords, reflecting the revocation. */
        val appPasswords: List<AppPasswordQuery.AppPasswordType>,
    )

    @RequireAuth
    fun revokeAppPassword(
        @GraphQLIgnore
        userId: Int,
        @GraphQLIgnore
        role: List<UserRole>,
        input: RevokeAppPasswordInput,
    ): RevokeAppPasswordPayload {
        val isAdmin = role.contains(UserRole.ADMIN)

        AppPasswordService.revoke(input.id, userId, isAdmin)

        // return the caller's (possibly filtered) list reflecting the change
        val passwords =
            AppPasswordService.list(userId, includeRevoked = isAdmin).map {
                AppPasswordQuery.AppPasswordType(
                    id = it.id,
                    name = it.name,
                    createdAt = it.createdAt,
                    lastUsedAt = it.lastUsedAt,
                    revoked = it.revoked,
                )
            }

        return RevokeAppPasswordPayload(
            clientMutationId = input.clientMutationId,
            appPasswords = passwords,
        )
    }
}
