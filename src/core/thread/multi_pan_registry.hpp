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

#include "coap/coap.hpp"
#include "common/clearable.hpp"
#include "common/error.hpp"
#include "common/locator.hpp"
#include "common/non_copyable.hpp"
#include "common/notifier.hpp"
#include "common/timer.hpp"
#include "common/tlvs.hpp"
#include "mac/mac_types.hpp"
#include "thread/pan_id_assignment.hpp"
#include "thread/tmf.hpp"
#include "thread/uri_paths.hpp"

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
 *
 * Replication: the Leader holds the authoritative copy and its version. The active commissioner writes changes to the
 * Leader (`c/mr`, with its Commissioner Session ID and the version it last saw); it also applies them to its own copy
 * at once. The Leader announces `{version, hash}` in Network Data (a Service TLV with a vendor Enterprise Number), and
 * every router fetches the registry (`c/mg`) when the announcement differs from its copy, and saves it in Settings. A
 * new Leader announces its own (latest) copy. After a partition change, a router pushes the entries the new Leader
 * lacks ("merge"); on a conflict the Leader's entry is kept.
 */
class Registry : public InstanceLocator, private NonCopyable
{
    friend class ot::Notifier;
    friend class Tmf::Agent;

public:
    static constexpr uint8_t kMaxEntries = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_MAX_ENTRIES; ///< Max devices.
    static constexpr uint8_t kMaxGroupId = OPENTHREAD_CONFIG_MULTI_PAN_MAX_PANS;             ///< Max Group ID.

    static constexpr uint32_t kEnterpriseNumber =
        OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_ENTERPRISE_NUMBER; ///< Enterprise Number of the announcement.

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
     * Restores the registry from non-volatile settings.
     */
    void Restore(void);

    /**
     * Gets the registry version (the Leader's version this copy corresponds to).
     *
     * @returns The version.
     */
    uint32_t GetVersion(void) const { return mVersion; }

    /**
     * Gets a hash of the registry content (entries and key generations).
     *
     * @returns The hash.
     */
    uint16_t GetHash(void) const;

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
     * Adds a device to a group, or moves it to another group (commissioner only).
     *
     * The change is applied to this copy at once and written to the Leader. If it frees the device's previous Group
     * ID, that group's key generation is bumped.
     *
     * @param[in] aEui64    The device's EUI-64.
     * @param[in] aGroupId  The Group ID (1 ... `kMaxGroupId`).
     * @param[in] aSolo     TRUE if this is a solo device's own group.
     *
     * @retval kErrorNone         Successfully added or updated the entry.
     * @retval kErrorInvalidArgs  @p aGroupId is not valid.
     * @retval kErrorAlready      @p aGroupId is the solo group of another device (or, for a solo device, in use).
     * @retval kErrorNoBufs       The registry (or the queue of changes for the Leader) is full.
     */
    Error SetMember(const Mac::ExtAddress &aEui64, uint8_t aGroupId, bool aSolo);

    /**
     * Removes a device (commissioner only). If this frees its Group ID, that group's key generation is bumped.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @retval kErrorNone      Successfully removed the device.
     * @retval kErrorNotFound  The device is not registered.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
     */
    Error RemoveMember(const Mac::ExtAddress &aEui64);

    /**
     * Removes every device of a group, and bumps its key generation (commissioner only).
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval kErrorNone      Successfully removed the group.
     * @retval kErrorNotFound  No device uses @p aGroupId.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
     */
    Error RemoveGroup(uint8_t aGroupId);

    /**
     * Bumps the key generation of a group, which gives its PAN a new key on every node (commissioner only).
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval kErrorNone      Successfully bumped the key generation.
     * @retval kErrorNotFound  No device uses @p aGroupId.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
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

    /**
     * Removes the infrastructure-only parts from a copy of the Network Data: the registry announcement (a Service
     * TLV) and the Commissioning Data (with the per-PAN Steering Data).
     *
     * Used for the Network Data given to end devices: they must not learn they are on a Multi-PAN network, and a
     * stock router-eligible end device without Commissioning Data never answers joiners' Discovery Requests (so it
     * never acts as a Joiner Router).
     *
     * @param[in,out] aNetworkData  The Network Data TLVs.
     * @param[in,out] aLength       The length of @p aNetworkData.
     */
    static void RemoveInfrastructureData(uint8_t *aNetworkData, uint8_t &aLength);

    /**
     * Handles a TMF request (`c/mg`, `c/mr`) received by the Leader.
     *
     * @tparam    kUri  The URI.
     * @param[in] aMsg  The request.
     */
    template <Uri kUri> void HandleTmf(Coap::Msg &aMsg);

private:
    static constexpr uint8_t  kMaxPendingChanges = 16;
    static constexpr uint32_t kRetryDelay        = 5000; // msec
    static constexpr uint8_t  kServiceData       = 0x4d; // 'M'
    static constexpr uint16_t kSettingsKey       = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_SETTINGS_KEY;

    enum Op : uint8_t
    {
        kOpSet        = 0, // Add or move a group member.
        kOpSetSolo    = 1, // Add or move a solo device.
        kOpRemove     = 2, // Remove a device.
        kOpRemoveGroup = 3, // Remove every device of a group.
        kOpSetKeyGen  = 4, // Set a group's key generation (to `mValue`, if newer).
        kOpMerge      = 5, // Partition merge: add a member if the device is unknown.
        kOpMergeSolo  = 6, // Partition merge: add a solo device if the device is unknown.
    };

    OT_TOOL_PACKED_BEGIN
    struct Change
    {
        uint8_t         mOp;
        Mac::ExtAddress mEui64;
        uint8_t         mGroupId;
        uint8_t         mValue;
    } OT_TOOL_PACKED_END;

    enum TlvType : uint8_t
    {
        kStatusTlv      = 0,
        kVersionTlv     = 1,
        kEntriesTlv     = 2,
        kGenerationsTlv = 3,
        kChangesTlv     = 4,
    };

    typedef UintTlvInfo<kStatusTlv, uint8_t>   StatusTlv;
    typedef UintTlvInfo<kVersionTlv, uint32_t> VersionTlv;

    enum Status : uint8_t
    {
        kStatusAccept        = 0,
        kStatusRejectStale   = 1, // The version is not the Leader's: fetch and retry.
        kStatusRejectSession = 2, // Not the active commissioner.
        kStatusRejectInvalid = 3, // A change can't be applied.
    };

    struct Snapshot
    {
        Entry    mEntries[kMaxEntries];
        uint8_t  mGroupKeyGens[kMaxGroupId + 1];
        uint32_t mVersion;
    };

    Entry *FindEntry(const Mac::ExtAddress &aEui64);
    Error  ApplyChange(const Change &aChange, bool aAtLeader);
    Error  SubmitChange(const Change &aChange);
    void   ReleaseGroupIfUnused(uint8_t aGroupId);
    void   HandleContentChanged(void);
    void   ApplyKeyGenerations(void);
    void   Save(void) const;
    void   TakeSnapshot(Snapshot &aSnapshot) const;
    void   RestoreSnapshot(const Snapshot &aSnapshot);

    void  HandleNotifierEvents(Events aEvents);
    void  HandleTimer(void);
    void  UpdateAnnouncement(void);
    bool  FindAnnouncement(uint32_t &aVersion, uint16_t &aHash) const;
    void  CheckAnnouncement(void);
    void  SendFetch(void);
    void  SendWrite(void);
    void  SendMerge(const Change *aChanges, uint8_t aNumChanges, const uint8_t *aGens);
    Error AppendContent(Coap::Message &aMessage) const;
    Error ReadContent(const Coap::Message &aMessage, Snapshot &aSnapshot) const;

    DeclareTmfResponseHandlerIn(Registry, HandleFetchResponse);
    DeclareTmfResponseHandlerIn(Registry, HandleWriteResponse);
    DeclareTmfResponseHandlerIn(Registry, HandleMergeResponse);

    using RetryTimer = TimerMilliIn<Registry, &Registry::HandleTimer>;

    Entry      mEntries[kMaxEntries];
    uint8_t    mGroupKeyGens[kMaxGroupId + 1]; // Indexed by Group ID.
    uint32_t   mVersion;
    Change     mPendingChanges[kMaxPendingChanges]; // Written locally, not yet accepted by the Leader.
    uint8_t    mNumPendingChanges;
    uint8_t    mNumChangesInFlight;
    bool       mFetchInFlight : 1;
    bool       mFetchNeeded : 1;
    bool       mMergeAfterFetch : 1;
    bool       mIsPublished : 1;
    uint32_t   mPublishedVersion;
    uint16_t   mPublishedHash;
    uint32_t   mPartitionId;
    RetryTimer mTimer;
};

DeclareTmfHandler(Registry, kUriMultiPanRegistryGet);
DeclareTmfHandler(Registry, kUriMultiPanRegistrySet);

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#endif // OT_CORE_THREAD_MULTI_PAN_REGISTRY_HPP_
