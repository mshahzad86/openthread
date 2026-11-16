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
 *   This file includes definitions for the Multi-PAN group registry (EUI-64 -> Group ID, onboarding state).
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
#include "common/offset_range.hpp"
#include "common/time.hpp"
#include "common/timer.hpp"
#include "common/tlvs.hpp"
#include "mac/mac_types.hpp"
#include "thread/pan_id_assignment.hpp"
#include "thread/tmf.hpp"
#include "thread/uri_paths.hpp"

namespace ot {
namespace MultiPan {

/**
 * Implements the Multi-PAN group registry: which group (and so which end-device PAN) every registered device uses, and
 * which group each device was onboarded on.
 *
 * A group's PAN is calculated from its Group ID (`KeyManager::GetPanIdForGroup()`), so every node that holds the same
 * registry and dataset agrees on `EUI-64 -> group -> PAN`. A device that is not in a group is a "solo" device: a
 * group of one, with its own Group ID.
 *
 * Each entry has a target group (`groupId`, set by the commissioner's group commands) and an onboarding state: the
 * group the device was onboarded on (`onboardedGroupId`, set when the commissioner accepts the device's Joiner
 * Finalize), an "onboarding slot" that is open for a limited time after that, and the device's extended address once
 * it attached (the "binding"). A router admits a child on an end-device PAN only if the registry binds its extended
 * address to that PAN's group, or an onboarding slot is open for that group (`IsChildAdmissible()`). Removing a
 * device (or its group) from the registry therefore offboards it: routers evict it and refuse it when it comes back.
 * The first device to attach while a slot is open is bound by the Leader (routers report attaches with `c/ma`). If two
 * devices attach during one slot, the binding is ambiguous: it is cleared, and the operator must onboard again.
 *
 * The registry also holds each group's key generation (`groupKeyGen`), which is part of its PAN key. It is bumped by
 * the Leader only when a group becomes completely free (no entry has it as its group or its onboarded group), so the
 * next devices to use that Group ID never get a key an earlier device had. Key generations never go back: whenever a
 * copy is adopted, the newer generation of each group wins.
 *
 * Replication: the Leader holds the authoritative copy. The active commissioner writes changes to the Leader (`c/mr`,
 * with its Commissioner Session ID and the version it last saw); it also applies them to its own copy at once, but
 * does not save it before the Leader accepts. The Leader announces `{version, hash}` in Network Data (a Service TLV
 * with a vendor Enterprise Number). A copy is identified by `(version, hash)`; the "newer" one has the higher
 * version, or on equal versions the higher hash. A router whose copy is older than the announcement fetches the
 * Leader's (`c/mg`, in pages) and saves it in Settings. A router whose copy is newer (e.g. after a Leader change)
 * tells the Leader (`c/mn`); the Leader fetches that router's copy (from a router only) and adopts it if it is still
 * newer. For a short time after becoming Leader, a node rejects commissioner writes so that such copies can arrive
 * first.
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
     * Represents a registry entry (also its wire and settings format, 19 bytes).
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
         * Gets the device's (target) Group ID.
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

        /**
         * Gets the Group ID the device was onboarded on.
         *
         * @returns The Group ID, or zero if the device is not onboarded.
         */
        uint8_t GetOnboardedGroupId(void) const { return mOnboardedGroupId; }

        /**
         * Indicates whether the device is onboarded.
         *
         * @retval TRUE   The device was onboarded (on `GetOnboardedGroupId()`).
         * @retval FALSE  The device is not onboarded.
         */
        bool IsOnboarded(void) const { return mOnboardedGroupId != kUnboundGroupId; }

        /**
         * Indicates whether the device is bound: onboarded, and its extended address is known.
         *
         * @retval TRUE   The device is bound.
         * @retval FALSE  The device is not bound.
         */
        bool IsBound(void) const { return IsOnboarded() && HasExtAddress(); }

        /**
         * Indicates whether the entry's onboarding slot is open: a device attaching on the onboarded group's PAN with
         * no binding of its own is taken as this device.
         *
         * @retval TRUE   The slot is open.
         * @retval FALSE  The slot is closed.
         */
        bool IsOnboardingSlotOpen(void) const { return (mFlags & kFlagSlotOpen) != 0; }

        /**
         * Gets the device's extended address after it joined.
         *
         * @returns The extended address (all zero if unknown).
         */
        const Mac::ExtAddress &GetExtAddress(void) const { return mExtAddress; }

    private:
        static constexpr uint8_t kFlagSolo     = 1 << 0;
        static constexpr uint8_t kFlagSlotOpen = 1 << 1;
        static constexpr uint8_t kFlagsMask    = kFlagSolo | kFlagSlotOpen;

        bool HasExtAddress(void) const
        {
            bool hasAddress = false;

            for (uint8_t byte : mExtAddress.m8)
            {
                hasAddress = hasAddress || (byte != 0);
            }

            return hasAddress;
        }

        void SetSolo(bool aSolo)
        {
            mFlags = static_cast<uint8_t>(aSolo ? (mFlags | kFlagSolo) : (mFlags & ~kFlagSolo));
        }

        void SetSlotOpen(bool aOpen)
        {
            mFlags = static_cast<uint8_t>(aOpen ? (mFlags | kFlagSlotOpen) : (mFlags & ~kFlagSlotOpen));
        }

        Mac::ExtAddress mEui64;
        uint8_t         mGroupId;
        uint8_t         mFlags;
        uint8_t         mOnboardedGroupId;
        Mac::ExtAddress mExtAddress;
    } OT_TOOL_PACKED_END;

    static_assert(sizeof(Entry) == 19, "Registry entry must be 19 bytes");

    /**
     * Initializes the registry.
     *
     * @param[in] aInstance  The OpenThread instance.
     */
    explicit Registry(Instance &aInstance);

    /**
     * Restores the registry from non-volatile settings (migrating the earlier single-record format if found).
     */
    void Restore(void);

    /**
     * Gets the registry version (the Leader's version this copy corresponds to).
     *
     * @returns The version.
     */
    uint32_t GetVersion(void) const { return mVersion; }

    /**
     * Gets a hash of the registry content (entries and key generations). It does not depend on entry order.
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
     * Gets the (target) Group ID of a device.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @returns The Group ID, or `kUnboundGroupId` if the device is not registered.
     */
    uint8_t FindGroupId(const Mac::ExtAddress &aEui64) const;

    /**
     * Indicates whether a Group ID is used by at least one registered device, as its group or its onboarded group.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval TRUE   The Group ID is in use.
     * @retval FALSE  The Group ID is free (or `kUnboundGroupId`).
     */
    bool IsGroupInUse(uint8_t aGroupId) const;

    /**
     * Indicates whether a Group ID is the group of a solo device other than a given one.
     *
     * Also TRUE when no other device has @p aGroupId as its group but another device is still onboarded on it (a
     * device moved to another group keeps its old PAN until it is onboarded again), so a new member would share that
     * device's PAN and key.
     *
     * @param[in] aGroupId  The Group ID.
     * @param[in] aExcept   The EUI-64 to ignore.
     *
     * @retval TRUE   Another device uses @p aGroupId as its solo group.
     * @retval FALSE  No other device uses @p aGroupId as its solo group.
     */
    bool IsSoloGroupOfAnother(uint8_t aGroupId, const Mac::ExtAddress &aExcept) const;

    /**
     * Indicates whether the onboarding slot of a device other than a given one is open on a group.
     *
     * Only one device is onboarded on a group at a time.
     *
     * @param[in] aGroupId  The Group ID.
     * @param[in] aEui64    The EUI-64 to ignore.
     *
     * @retval TRUE   Another device has an open onboarding slot on @p aGroupId.
     * @retval FALSE  No other device has an open onboarding slot on @p aGroupId.
     */
    bool IsOnboardingSlotOpenForOther(uint8_t aGroupId, const Mac::ExtAddress &aEui64) const;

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
     * The change is applied to this copy at once and written to the Leader. It never touches the device's onboarded
     * state: a moved device keeps its current PAN until it is onboarded again.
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
     * Removes a device (commissioner only).
     *
     * A device that is onboarded is offboarded: routers evict it and refuse it when it attaches again.
     *
     * @param[in] aEui64  The device's EUI-64.
     *
     * @retval kErrorNone      Successfully removed the device.
     * @retval kErrorNotFound  The device is not registered.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
     */
    Error RemoveMember(const Mac::ExtAddress &aEui64);

    /**
     * Removes every device whose group is a given group (commissioner only).
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @retval kErrorNone      Successfully removed the group.
     * @retval kErrorNotFound  No device uses @p aGroupId as its group.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
     */
    Error RemoveGroup(uint8_t aGroupId);

    /**
     * Marks a device as being onboarded on a group, and opens its onboarding slot (commissioner only).
     *
     * Called when the commissioner accepts the device's Joiner Finalize. The device's entry must exist with group
     * @p aGroupId. Its extended address is cleared, so the first device to attach on the group's PAN is bound.
     *
     * @param[in] aEui64    The device's EUI-64.
     * @param[in] aGroupId  The Group ID the device is onboarded on (its group).
     *
     * @retval kErrorNone      Successfully marked the device.
     * @retval kErrorNotFound  The device is not registered, or not in group @p aGroupId.
     * @retval kErrorNoBufs    The queue of changes for the Leader is full.
     */
    Error MarkOnboarding(const Mac::ExtAddress &aEui64, uint8_t aGroupId);

    /**
     * Gets an entry by index (for iterating over the registry).
     *
     * @param[in] aIndex  The index (0 ... `kMaxEntries` - 1).
     *
     * @returns The entry (possibly not in use), or `nullptr` if @p aIndex is out of range.
     */
    const Entry *GetEntryAt(uint8_t aIndex) const { return (aIndex < kMaxEntries) ? &mEntries[aIndex] : nullptr; }

    /**
     * Indicates whether this router may accept a child on an end-device PAN.
     *
     * A child is admissible if some entry is onboarded on the PAN's group and either has the child's extended
     * address bound, or has its onboarding slot open.
     *
     * @param[in] aPanId       The PAN ID the child uses.
     * @param[in] aExtAddress  The child's extended address.
     *
     * @retval TRUE   The child is admissible.
     * @retval FALSE  The child is not admissible.
     */
    bool IsChildAdmissible(Mac::PanId aPanId, const Mac::ExtAddress &aExtAddress) const;

    /**
     * Reports that a child became valid on an end-device PAN.
     *
     * If the registry does not bind the child's extended address to the PAN's group yet, it is reported to the Leader
     * (`c/ma`), which binds it if exactly one onboarding slot is open on that group.
     *
     * @param[in] aPanId       The PAN ID the child uses.
     * @param[in] aExtAddress  The child's extended address.
     */
    void HandleChildAttached(Mac::PanId aPanId, const Mac::ExtAddress &aExtAddress);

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
     * Handles a TMF request (`c/mg`, `c/mr`, `c/ma`, `c/mn`).
     *
     * @tparam    kUri  The URI.
     * @param[in] aMsg  The request.
     */
    template <Uri kUri> void HandleTmf(Coap::Msg &aMsg);

private:
    static constexpr uint8_t  kMaxPendingChanges  = 16;
    static constexpr uint8_t  kMaxAttachQueue     = 4;
    static constexpr uint8_t  kMaxBufferedReports = 4;
    static constexpr uint8_t  kEntriesPerPage     = 32;
    static constexpr uint8_t  kMaxFetchRestarts   = 3;
    static constexpr uint8_t  kMaxAttachAttempts  = 2;
    static constexpr uint32_t kRetryDelay         = 5000;   // msec
    static constexpr uint32_t kNotifyInterval     = 30000;  // msec
    static constexpr uint32_t kSyncWindow         = 20000;  // msec
    static constexpr uint32_t kSlotLifetime       = 120000; // msec
    static constexpr uint8_t  kServiceData        = 0x4d;   // 'M'
    static constexpr uint8_t  kSettingsFormat     = 1;
    static constexpr uint16_t kSettingsKey        = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_SETTINGS_KEY;
    static constexpr uint16_t kEntriesSettingsKey = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_ENTRIES_SETTINGS_KEY;
    static constexpr uint16_t kLegacySettingsKey  = OPENTHREAD_CONFIG_MULTI_PAN_REGISTRY_LEGACY_SETTINGS_KEY;
    static constexpr uint16_t kSettingsHeaderSize = 1 + sizeof(uint32_t) + kMaxGroupId + 1;
    static constexpr uint8_t  kLegacyEntrySize    = 10;
    static constexpr uint16_t kLeaderRloc16Marker = 0xfffe; // `mFetchPeerRloc16` when the peer is the Leader.

    enum Op : uint8_t
    {
        kOpSet         = 0, // Add or move a group member.
        kOpSetSolo     = 1, // Add or move a solo device.
        kOpRemove      = 2, // Remove a device.
        kOpRemoveGroup = 3, // Remove every device of a group.
        kOpOnboarding  = 4, // A device is onboarded on its group: open its onboarding slot.
    };

    OT_TOOL_PACKED_BEGIN
    struct Change
    {
        uint8_t         mOp;
        Mac::ExtAddress mEui64;
        uint8_t         mGroupId;
    } OT_TOOL_PACKED_END;

    enum TlvType : uint8_t
    {
        kStatusTlv      = 0,
        kVersionTlv     = 1,
        kEntriesTlv     = 2,
        kGenerationsTlv = 3,
        kChangesTlv     = 4,
        kHashTlv        = 5,
        kTotalTlv       = 6,
        kOffsetTlv      = 7,
        kPanIdTlv       = 8,
        kExtAddressTlv  = 9,
    };

    typedef UintTlvInfo<kStatusTlv, uint8_t>               StatusTlv;
    typedef UintTlvInfo<kVersionTlv, uint32_t>             VersionTlv;
    typedef UintTlvInfo<kHashTlv, uint16_t>                HashTlv;
    typedef UintTlvInfo<kTotalTlv, uint8_t>                TotalTlv;
    typedef UintTlvInfo<kOffsetTlv, uint16_t>              OffsetTlv;
    typedef UintTlvInfo<kPanIdTlv, uint16_t>               PanIdTlv;
    typedef SimpleTlvInfo<kExtAddressTlv, Mac::ExtAddress> ExtAddressTlv;

    enum Status : uint8_t
    {
        kStatusAccept        = 0,
        kStatusRejectStale   = 1, // The version is not the Leader's: fetch and retry.
        kStatusRejectSession = 2, // Not the active commissioner.
        kStatusRejectInvalid = 3, // A change can't be applied.
        kStatusRejectBusy    = 4, // The Leader is synchronizing: retry later.
    };

    struct Snapshot
    {
        Entry    mEntries[kMaxEntries];
        uint8_t  mGroupKeyGens[kMaxGroupId + 1];
        uint32_t mVersion;
    };

    struct Page // The header of a `c/mg` response.
    {
        uint32_t    mVersion;
        uint16_t    mHash;
        uint8_t     mTotal;
        uint16_t    mOffset;
        OffsetRange mGensRange;
        OffsetRange mEntriesRange;
    };

    struct AttachReport : public Clearable<AttachReport> // A router's report of a child, queued for the Leader.
    {
        Mac::PanId      mPanId;
        Mac::ExtAddress mExtAddress;
        uint8_t         mAttempts;
    };

    struct BufferedReport : public Clearable<BufferedReport> // Leader: an attach that no open slot matched (yet).
    {
        uint8_t         mGroupId; // Zero if the slot is free.
        Mac::ExtAddress mExtAddress;
        TimeMilli       mTime;
    };

    struct RecentBind : public Clearable<RecentBind> // Leader: the last device bound on a group.
    {
        bool            mValid;
        Mac::ExtAddress mExtAddress;
        TimeMilli       mTime;
    };

    // Lookups and entry changes
    Entry  *FindEntryForUpdate(const Mac::ExtAddress &aEui64);
    Entry  *FindFreeEntry(void);
    Entry  *FindBoundEntry(uint8_t aGroupId, const Mac::ExtAddress &aExtAddress);
    uint8_t CountOpenSlots(uint8_t aGroupId, Entry *&aOpenEntry);
    bool    HasAnyEntry(void) const;
    Error   ApplyChange(const Change &aChange, bool aAtLeader);
    Error   SubmitChange(const Change &aChange);
    bool    ReleaseFreedGroups(void);
    bool    MergeNewerGenerations(const uint8_t *aGroupKeyGens);
    void    SyncLiveGroups(void);
    void    HandleContentChanged(void);
    void    ApplyKeyGenerations(void);
    void    Reconcile(void);
    void    TakeSnapshot(Snapshot &aSnapshot) const;
    void    RestoreSnapshot(const Snapshot &aSnapshot);
    bool    GetSenderRloc16(const Coap::Msg &aMsg, uint16_t &aRloc16) const;

    static uint16_t ComputeHash(const Entry *aEntries, const uint8_t *aGroupKeyGens);
    static bool     IsNewer(uint32_t aVersion, uint16_t aHash, uint32_t aOtherVersion, uint16_t aOtherHash);
    static bool     IsValidEntry(const Entry &aEntry);

    // Settings
    void Save(void);
    void MigrateLegacySettings(void);

    // Announcement and synchronization
    void  HandleNotifierEvents(Events aEvents);
    void  HandleTimer(void);
    void  UpdateAnnouncement(void);
    bool  FindAnnouncement(uint32_t &aVersion, uint16_t &aHash) const;
    void  CheckAnnouncement(void);
    void  StartFetch(bool aFromLeader, uint16_t aRloc16, bool aHasExpected, uint32_t aVersion, uint16_t aHash);
    void  SendFetch(void);
    void  AdoptFetched(void);
    void  SendWrite(void);
    void  SendNotify(void);
    void  HandleNotifyTimer(void);
    void  RemovePendingChanges(uint8_t aCount);
    void  ReapplyPendingChanges(void);
    Error ReadPage(const Coap::Message &aMessage, Page &aPage) const;

    // Attach reports (router side)
    void SendAttach(void);
    void FinishAttachAttempt(bool aSuccess);
    void HandleAttachTimer(void);

    // Leader
    void BecomeLeader(void);
    void StepDown(void);
    void CommitLeaderChange(void);
    void StartSlotTimers(void);
    void UpdateLeaderTimer(void);
    void HandleLeaderTimer(void);
    bool CloseExpiredSlots(void);
    void ProcessAttachReport(uint8_t aGroupId, const Mac::ExtAddress &aExtAddress);
    bool MatchBufferedReports(void);

    DeclareTmfResponseHandlerIn(Registry, HandleFetchResponse);
    DeclareTmfResponseHandlerIn(Registry, HandleWriteResponse);
    DeclareTmfResponseHandlerIn(Registry, HandleNotifyResponse);
    DeclareTmfResponseHandlerIn(Registry, HandleAttachResponse);

    using RetryTimer  = TimerMilliIn<Registry, &Registry::HandleTimer>;
    using NotifyTimer = TimerMilliIn<Registry, &Registry::HandleNotifyTimer>;
    using AttachTimer = TimerMilliIn<Registry, &Registry::HandleAttachTimer>;
    using LeaderTimer = TimerMilliIn<Registry, &Registry::HandleLeaderTimer>;

    // The registry copy
    Entry    mEntries[kMaxEntries];
    uint8_t  mGroupKeyGens[kMaxGroupId + 1]; // Indexed by Group ID.
    bool     mGroupLive[kMaxGroupId + 1];    // Group IDs in use as of the last committed (Leader's) state.
    uint32_t mVersion;

    // The commissioner's changes (applied locally, not yet accepted by the Leader)
    Change  mPendingChanges[kMaxPendingChanges];
    uint8_t mNumPendingChanges;
    uint8_t mNumChangesInFlight;

    // Fetching (paged)
    Snapshot mFetched;
    uint32_t mFetchVersion;
    uint16_t mFetchHash;
    uint16_t mFetchPeerRloc16;
    uint8_t  mFetchCount;
    uint8_t  mFetchTotal;
    uint8_t  mFetchRestarts;
    bool     mFetchInFlight;
    bool     mFetchNeeded;
    bool     mFetchFromLeader;
    bool     mFetchExpected; // The first page must be `mFetchVersion` and `mFetchHash`.

    // Announcement
    bool     mIsPublished;
    uint32_t mPublishedVersion;
    uint16_t mPublishedHash;

    // Router side
    bool         mGensAhead;   // Some key generations of ours were newer than the Leader's copy we last adopted.
    bool         mSyncedValid; // `mSyncedVersion` and `mSyncedHash` identify the Leader's copy we last adopted.
    uint32_t     mSyncedVersion;
    uint16_t     mSyncedHash;
    bool         mNotifyInFlight;
    TimeMilli    mNotifyAllowedTime;
    AttachReport mAttachQueue[kMaxAttachQueue];
    uint8_t      mNumAttachQueued;
    bool         mAttachInFlight;

    // Leader
    bool           mIsLeader;
    bool           mInSyncWindow;
    TimeMilli      mSyncWindowEnd;
    TimeMilli      mSlotOpenTime[kMaxEntries];
    RecentBind     mRecentBinds[kMaxGroupId + 1];
    BufferedReport mBufferedReports[kMaxBufferedReports];

    RetryTimer  mTimer;
    NotifyTimer mNotifyTimer;
    AttachTimer mAttachTimer;
    LeaderTimer mLeaderTimer;
};

DeclareTmfHandler(Registry, kUriMultiPanRegistryAttach);
DeclareTmfHandler(Registry, kUriMultiPanRegistryGet);
DeclareTmfHandler(Registry, kUriMultiPanRegistryNotify);
DeclareTmfHandler(Registry, kUriMultiPanRegistrySet);

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#endif // OT_CORE_THREAD_MULTI_PAN_REGISTRY_HPP_
