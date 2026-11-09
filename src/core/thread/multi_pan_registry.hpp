/*
 *  Copyright (c) 2026, The OpenThread Authors.
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *  1. Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *  2. Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in the
 *     documentation and/or other materials provided with the distribution.
 *  3. Neither the name of the copyright holder nor the
 *     names of its contributors may be used to endorse or promote products
 *     derived from this software without specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * @file
 *   This file includes definitions for the Multi-PAN group registry (EUI-64 -> Group ID).
 */

#ifndef OT_CORE_THREAD_MULTI_PAN_REGISTRY_HPP_
#define OT_CORE_THREAD_MULTI_PAN_REGISTRY_HPP_

#include "openthread-core-config.h"

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#include <stdint.h>

#include "common/clearable.hpp"
#include "common/error.hpp"
#include "common/locator.hpp"
#include "common/non_copyable.hpp"
#include "mac/mac_types.hpp"
#include "thread/pan_id_assignment.hpp"

namespace ot {
namespace MultiPan {

/**
 * Implements the Multi-PAN group registry: which group (and so which end-device PAN) every registered device uses.
 *
 * A group's PAN is calculated from its Group ID (`KeyManager::GetPanIdForGroup()`), so every node that holds the same
 * registry and dataset agrees on `EUI-64 -> group -> PAN`. A device that is not in a group is a "solo" device: a
 * group of one, with its own Group ID.
 *
 * The registry also holds each group's key generation (`groupKeyGen`), which is part of its PAN key. It is bumped
 * whenever a Group ID is freed or rekeyed, so the next devices to use that Group ID never get a key an earlier device
 * had.
 */
class Registry : public InstanceLocator, private NonCopyable
{
public:
    static constexpr uint8_t kMaxEntries = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_MAX_ENTRIES; ///< Max devices.
    static constexpr uint8_t kMaxGroupId = OPENTHREAD_CONFIG_MULTI_PAN_MAX_PANS;             ///< Max Group ID.

    /**
     * Represents a registry entry (also its wire and settings format).
     */
    OT_TOOL_PACKED_BEGIN
    class Entry : public Clearable<Entry>
    {
        friend class Registry;

    public:
        /**
         * Indicates whether the entry is in use.
         *
         * @retval TRUE   The entry is in use.
         * @retval FALSE  The entry is free.
         */
        bool IsInUse(void) const { return mGroupId != kUnboundGroupId; }

        /**
         * Gets the device's EUI-64.
         *
         * @returns The EUI-64.
         */
        const Mac::ExtAddress &GetEui64(void) const { return mEui64; }

        /**
         * Gets the device's Group ID.
         *
         * @returns The Group ID.
         */
        uint8_t GetGroupId(void) const { return mGroupId; }

        /**
         * Indicates whether the device is a solo device (a group of one allocated by a commissioner).
         *
         * @retval TRUE   The device is a solo device.
         * @retval FALSE  The device is a member of an operator-defined group.
         */
        bool IsSolo(void) const { return (mFlags & kFlagSolo) != 0; }

    private:
        static constexpr uint8_t kFlagSolo = 1 << 0;

        void Set(const Mac::ExtAddress &aEui64, uint8_t aGroupId, bool aSolo)
        {
            mEui64   = aEui64;
            mGroupId = aGroupId;
            mFlags   = aSolo ? kFlagSolo : 0;
        }

        Mac::ExtAddress mEui64;
        uint8_t         mGroupId;
        uint8_t         mFlags;
    } OT_TOOL_PACKED_END;

    /**
     * Initializes the registry.
     *
     * @param[in] aInstance  The OpenThread instance.
     */
    explicit Registry(Instance &aInstance);

    /**
     * Gets the registry version (incremented on every change).
     *
     * @returns The version.
     */
    uint32_t GetVersion(void) const { return mVersion; }

    /**
     * Finds the entry of a device.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @returns The entry, or `nullptr` if the device is not registered.
     */
    const Entry *FindEntry(const Mac::ExtAddress &aEui64) const;

    /**
     * Gets the Group ID of a device.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @returns The Group ID, or `kUnboundGroupId` if the device is not registered.
     */
    uint8_t FindGroupId(const Mac::ExtAddress &aEui64) const;

    /**
     * Indicates whether a Group ID is used by at least one registered device.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval TRUE   The Group ID is in use.
     * @retval FALSE  The Group ID is free (or `kUnboundGroupId`).
     */
    bool IsGroupInUse(uint8_t aGroupId) const;

    /**
     * Indicates whether a Group ID is used by a solo device other than a given one.
     *
     * @param[in] aGroupId  The Group ID.
     * @param[in] aExcept   The EUI-64 to ignore.
     *
     * @retval TRUE   Another device uses @p aGroupId as its solo group.
     * @retval FALSE  No other device uses @p aGroupId as its solo group.
     */
    bool IsSoloGroupOfAnother(uint8_t aGroupId, const Mac::ExtAddress &aExcept) const;

    /**
     * Gets the key generation of a group.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @returns The key generation.
     */
    uint8_t GetGroupKeyGeneration(uint8_t aGroupId) const;

    /**
     * Adds a device to a group, or moves it to another group.
     *
     * If this frees the device's previous Group ID, that group's key generation is bumped.
     *
     * @param[in] aEui64    The device's EUI-64.
     * @param[in] aGroupId  The Group ID (1 ... `kMaxGroupId`).
     * @param[in] aSolo     TRUE if this is a solo device's own group.
     *
     * @retval kErrorNone         Successfully added or updated the entry.
     * @retval kErrorInvalidArgs  @p aGroupId is not valid.
     * @retval kErrorNoBufs       The registry is full.
     */
    Error SetMember(const Mac::ExtAddress &aEui64, uint8_t aGroupId, bool aSolo);

    /**
     * Removes a device. If this frees its Group ID, that group's key generation is bumped.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @retval kErrorNone      Successfully removed the device.
     * @retval kErrorNotFound  The device is not registered.
     */
    Error RemoveMember(const Mac::ExtAddress &aEui64);

    /**
     * Removes every device of a group, and bumps its key generation.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval kErrorNone      Successfully removed the group.
     * @retval kErrorNotFound  No device uses @p aGroupId.
     */
    Error RemoveGroup(uint8_t aGroupId);

    /**
     * Bumps the key generation of a group, which gives its PAN a new key.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval kErrorNone      Successfully bumped the key generation.
     * @retval kErrorNotFound  No device uses @p aGroupId.
     */
    Error BumpGroupKeyGeneration(uint8_t aGroupId);

    /**
     * Gets an entry by index (for iterating over the registry).
     *
     * @param[in] aIndex  The index (0 ... `kMaxEntries` - 1).
     *
     * @returns The entry (possibly not in use), or `nullptr` if @p aIndex is out of range.
     */
    const Entry *GetEntryAt(uint8_t aIndex) const { return (aIndex < kMaxEntries) ? &mEntries[aIndex] : nullptr; }

private:
    Entry *FindEntry(const Mac::ExtAddress &aEui64);
    void   ReleaseGroupIfUnused(uint8_t aGroupId);
    void   HandleChanged(void);
    void   ApplyKeyGenerations(void);

    Entry    mEntries[kMaxEntries];
    uint8_t  mGroupKeyGens[kMaxGroupId + 1]; // Indexed by Group ID.
    uint32_t mVersion;
};

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#endif // OT_CORE_THREAD_MULTI_PAN_REGISTRY_HPP_
