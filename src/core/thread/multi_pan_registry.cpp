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
 *   This file implements the Multi-PAN group registry and its replication.
 */

#include "multi_pan_registry.hpp"

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#if !OPENTHREAD_CONFIG_TMF_NETDATA_SERVICE_ENABLE
#error "Multi-PAN requires OPENTHREAD_CONFIG_TMF_NETDATA_SERVICE_ENABLE (OT_SERVICE) for the registry announcement"
#endif

#include "instance/instance.hpp"

namespace ot {
namespace MultiPan {

RegisterLogModule("MultiPanReg");

namespace {

// Wrap-aware "is newer" for 8-bit key generations.
bool IsNewerGeneration(uint8_t aCandidate, uint8_t aCurrent)
{
    return static_cast<int8_t>(static_cast<uint8_t>(aCandidate - aCurrent)) > 0;
}

} // namespace

Registry::Registry(Instance &aInstance)
    : InstanceLocator(aInstance)
    , mVersion(0)
    , mNumPendingChanges(0)
    , mNumChangesInFlight(0)
    , mFetchVersion(0)
    , mFetchHash(0)
    , mFetchPeerRloc16(kLeaderRloc16Marker)
    , mFetchCount(0)
    , mFetchTotal(0)
    , mFetchRestarts(0)
    , mFetchInFlight(false)
    , mFetchNeeded(false)
    , mFetchFromLeader(true)
    , mFetchExpected(false)
    , mIsPublished(false)
    , mPublishedVersion(0)
    , mPublishedHash(0)
    , mGensAhead(false)
    , mSyncedValid(false)
    , mSyncedVersion(0)
    , mSyncedHash(0)
    , mNotifyInFlight(false)
    , mNotifyAllowedTime(0)
    , mNumAttachQueued(0)
    , mAttachInFlight(false)
    , mIsLeader(false)
    , mInSyncWindow(false)
    , mSyncWindowEnd(0)
    , mTimer(aInstance)
    , mNotifyTimer(aInstance)
    , mAttachTimer(aInstance)
    , mLeaderTimer(aInstance)
{
    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    ClearAllBytes(mGroupKeyGens);
    ClearAllBytes(mGroupLive);
    ClearAllBytes(mFetched);

    for (AttachReport &report : mAttachQueue)
    {
        report.Clear();
    }

    for (TimeMilli &time : mSlotOpenTime)
    {
        time = TimeMilli(0);
    }

    for (RecentBind &recent : mRecentBinds)
    {
        recent.Clear();
    }

    for (BufferedReport &report : mBufferedReports)
    {
        report.Clear();
    }
}

//---------------------------------------------------------------------------------------------------------------------
// Lookups

const Registry::Entry *Registry::FindEntry(const Mac::ExtAddress &aEui64) const
{
    const Entry *rval = nullptr;

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse() && (entry.GetEui64() == aEui64))
        {
            rval = &entry;
            break;
        }
    }

    return rval;
}

Registry::Entry *Registry::FindEntryForUpdate(const Mac::ExtAddress &aEui64)
{
    return AsNonConst(AsConst(this)->FindEntry(aEui64));
}

Registry::Entry *Registry::FindFreeEntry(void)
{
    Entry *rval = nullptr;

    for (Entry &entry : mEntries)
    {
        if (!entry.IsInUse())
        {
            rval = &entry;
            break;
        }
    }

    return rval;
}

Registry::Entry *Registry::FindBoundEntry(uint8_t aGroupId, const Mac::ExtAddress &aExtAddress)
{
    Entry *rval = nullptr;

    for (Entry &entry : mEntries)
    {
        if (entry.IsInUse() && (entry.GetOnboardedGroupId() == aGroupId) && entry.IsBound() &&
            (entry.GetExtAddress() == aExtAddress))
        {
            rval = &entry;
            break;
        }
    }

    return rval;
}

uint8_t Registry::CountOpenSlots(uint8_t aGroupId, Entry *&aOpenEntry)
{
    uint8_t count = 0;

    aOpenEntry = nullptr;

    for (Entry &entry : mEntries)
    {
        if (entry.IsInUse() && entry.IsOnboardingSlotOpen() && (entry.GetOnboardedGroupId() == aGroupId))
        {
            if (aOpenEntry == nullptr)
            {
                aOpenEntry = &entry;
            }

            count++;
        }
    }

    return count;
}

bool Registry::HasAnyEntry(void) const
{
    bool hasEntry = false;

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse())
        {
            hasEntry = true;
            break;
        }
    }

    return hasEntry;
}

uint8_t Registry::FindGroupId(const Mac::ExtAddress &aEui64) const
{
    const Entry *entry = FindEntry(aEui64);

    return (entry != nullptr) ? entry->GetGroupId() : kUnboundGroupId;
}

bool Registry::IsGroupInUse(uint8_t aGroupId) const
{
    bool inUse = false;

    VerifyOrExit(aGroupId != kUnboundGroupId);

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse() && ((entry.GetGroupId() == aGroupId) || (entry.GetOnboardedGroupId() == aGroupId)))
        {
            inUse = true;
            break;
        }
    }

exit:
    return inUse;
}

bool Registry::IsSoloGroupOfAnother(uint8_t aGroupId, const Mac::ExtAddress &aExcept) const
{
    // Also TRUE when no other device has the group as its group but some
    // other device is still onboarded on it (it was moved to another
    // group and keeps the old PAN until it is onboarded again): a new
    // member would share that PAN and key with it.

    bool isSolo       = false;
    bool hasMember    = false;
    bool isLeftBehind = false;

    for (const Entry &entry : mEntries)
    {
        if (!entry.IsInUse() || (entry.GetEui64() == aExcept))
        {
            continue;
        }

        if (entry.GetGroupId() == aGroupId)
        {
            hasMember = true;
            isSolo    = isSolo || entry.IsSolo();
        }
        else if (entry.GetOnboardedGroupId() == aGroupId)
        {
            isLeftBehind = true;
        }
    }

    return isSolo || (!hasMember && isLeftBehind);
}

bool Registry::IsOnboardingSlotOpenForOther(uint8_t aGroupId, const Mac::ExtAddress &aEui64) const
{
    bool isOpen = false;

    VerifyOrExit(aGroupId != kUnboundGroupId);

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse() && entry.IsOnboardingSlotOpen() && (entry.GetOnboardedGroupId() == aGroupId) &&
            (entry.GetEui64() != aEui64))
        {
            isOpen = true;
            break;
        }
    }

exit:
    return isOpen;
}

uint8_t Registry::GetGroupKeyGeneration(uint8_t aGroupId) const
{
    return (aGroupId <= kMaxGroupId) ? mGroupKeyGens[aGroupId] : 0;
}

bool Registry::IsChildAdmissible(Mac::PanId aPanId, const Mac::ExtAddress &aExtAddress) const
{
    bool    admissible = false;
    uint8_t groupId    = Get<KeyManager>().GetGroupIdForPan(aPanId);

    VerifyOrExit(groupId != kUnboundGroupId);

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse() && (entry.GetOnboardedGroupId() == groupId) &&
            (entry.IsOnboardingSlotOpen() || (entry.IsBound() && (entry.GetExtAddress() == aExtAddress))))
        {
            admissible = true;
            break;
        }
    }

exit:
    return admissible;
}

uint16_t Registry::ComputeHash(const Entry *aEntries, const uint8_t *aGroupKeyGens)
{
    // Per-entry FNV-1a hashes are summed (so the entry order does not
    // matter), then mixed with the key generations (FNV-1a) and folded
    // to 16 bits.

    uint32_t sum = 0;
    uint32_t hash;

    for (uint16_t index = 0; index < kMaxEntries; index++)
    {
        const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&aEntries[index]);
        uint32_t       entryHash;

        if (!aEntries[index].IsInUse())
        {
            continue;
        }

        entryHash = 2166136261u;

        for (uint16_t i = 0; i < sizeof(Entry); i++)
        {
            entryHash = (entryHash ^ bytes[i]) * 16777619u;
        }

        sum += entryHash;
    }

    hash = 2166136261u ^ sum;

    for (uint16_t groupId = 0; groupId <= kMaxGroupId; groupId++)
    {
        hash = (hash ^ aGroupKeyGens[groupId]) * 16777619u;
    }

    return static_cast<uint16_t>((hash >> 16) ^ (hash & 0xffff));
}

uint16_t Registry::GetHash(void) const { return ComputeHash(mEntries, mGroupKeyGens); }

bool Registry::IsNewer(uint32_t aVersion, uint16_t aHash, uint32_t aOtherVersion, uint16_t aOtherHash)
{
    return (aVersion != aOtherVersion) ? (aVersion > aOtherVersion) : (aHash > aOtherHash);
}

bool Registry::IsValidEntry(const Entry &aEntry)
{
    return aEntry.IsInUse() && (aEntry.GetGroupId() <= kMaxGroupId) && (aEntry.GetOnboardedGroupId() <= kMaxGroupId) &&
           ((aEntry.mFlags & ~Entry::kFlagsMask) == 0) &&
           (!aEntry.IsOnboardingSlotOpen() || aEntry.IsOnboarded());
}

bool Registry::GetSenderRloc16(const Coap::Msg &aMsg, uint16_t &aRloc16) const
{
    // A TMF request received from the Thread network whose source is an RLOC.

    bool                isValid = false;
    const Ip6::Address &peer    = aMsg.mMessageInfo.GetPeerAddr();

    VerifyOrExit(!aMsg.mMessageInfo.IsHostInterface());
    VerifyOrExit(Get<Mle::Mle>().IsRoutingLocator(peer));

    aRloc16 = peer.GetIid().GetLocator();
    isValid = true;

exit:
    return isValid;
}

//---------------------------------------------------------------------------------------------------------------------
// Changes

Error Registry::ApplyChange(const Change &aChange, bool aAtLeader)
{
    // Applies a change to this copy. At the Leader, a change that is
    // already applied (e.g. the commissioner is the Leader and applied
    // it first) is accepted as a no-op. Key generations are never
    // touched here (see `ReleaseFreedGroups()`).

    Error   error   = kErrorNone;
    uint8_t groupId = aChange.mGroupId;
    Entry  *entry;

    switch (aChange.mOp)
    {
    case kOpSet:
    case kOpSetSolo:
    {
        bool solo = (aChange.mOp == kOpSetSolo);

        VerifyOrExit((groupId != kUnboundGroupId) && (groupId <= kMaxGroupId), error = kErrorInvalidArgs);

        entry = FindEntryForUpdate(aChange.mEui64);

        if ((entry != nullptr) && (entry->GetGroupId() == groupId) && (entry->IsSolo() == solo))
        {
            ExitNow();
        }

        if (solo)
        {
            // A solo group is its device's alone (nobody else has it as
            // its group, or is still onboarded on it).
            for (const Entry &other : mEntries)
            {
                VerifyOrExit(!other.IsInUse() || (other.GetEui64() == aChange.mEui64) ||
                                 ((other.GetGroupId() != groupId) && (other.GetOnboardedGroupId() != groupId)),
                             error = kErrorAlready);
            }
        }
        else
        {
            VerifyOrExit(!IsSoloGroupOfAnother(groupId, aChange.mEui64), error = kErrorAlready);
        }

        if (entry == nullptr)
        {
            entry = FindFreeEntry();
            VerifyOrExit(entry != nullptr, error = kErrorNoBufs);

            entry->Clear();
            entry->mEui64 = aChange.mEui64;
        }

        // The onboarded state of an existing entry is kept.
        entry->mGroupId = groupId;
        entry->SetSolo(solo);

        LogInfo("%s -> group %u%s", aChange.mEui64.ToString().AsCString(), groupId, solo ? " (solo)" : "");
        break;
    }

    case kOpRemove:
        entry = FindEntryForUpdate(aChange.mEui64);

        if (entry == nullptr)
        {
            error = aAtLeader ? kErrorNone : kErrorNotFound;
            ExitNow();
        }

        groupId = entry->GetGroupId();
        entry->Clear();
        LogInfo("%s removed (was group %u)", aChange.mEui64.ToString().AsCString(), groupId);
        break;

    case kOpRemoveGroup:
    {
        bool found = false;

        for (Entry &member : mEntries)
        {
            if (member.IsInUse() && (member.GetGroupId() == groupId))
            {
                member.Clear();
                found = true;
            }
        }

        if (!found)
        {
            error = aAtLeader ? kErrorNone : kErrorNotFound;
            ExitNow();
        }

        LogInfo("Group %u removed", groupId);
        break;
    }

    case kOpOnboarding:
        entry = FindEntryForUpdate(aChange.mEui64);

        VerifyOrExit((entry != nullptr) && (entry->GetGroupId() == groupId), error = kErrorNotFound);

        entry->mOnboardedGroupId = groupId;
        entry->mExtAddress.Clear();
        entry->SetSlotOpen(true);
        LogInfo("%s onboarding on group %u", aChange.mEui64.ToString().AsCString(), groupId);
        break;

    default:
        error = kErrorInvalidArgs;
        break;
    }

exit:
    return error;
}

bool Registry::ReleaseFreedGroups(void)
{
    // A group that was in use as of the last committed state and is now
    // completely free (no entry has it as its group or its onboarded
    // group) gets a new key generation, so the next devices to use it
    // never get a key an earlier device had.

    bool bumped = false;

    for (uint16_t id = 1; id <= kMaxGroupId; id++)
    {
        uint8_t groupId = static_cast<uint8_t>(id);
        bool    inUse   = IsGroupInUse(groupId);

        if (mGroupLive[groupId] && !inUse)
        {
            mGroupKeyGens[groupId]++;
            bumped = true;
            LogInfo("Group %u is free (key generation %u)", groupId, mGroupKeyGens[groupId]);
        }

        mGroupLive[groupId] = inUse;
    }

    return bumped;
}

bool Registry::MergeNewerGenerations(const uint8_t *aGroupKeyGens)
{
    bool merged = false;

    for (uint16_t id = 1; id <= kMaxGroupId; id++)
    {
        if (IsNewerGeneration(aGroupKeyGens[id], mGroupKeyGens[id]))
        {
            mGroupKeyGens[id] = aGroupKeyGens[id];
            merged            = true;
        }
    }

    return merged;
}

void Registry::SyncLiveGroups(void)
{
    for (uint16_t id = 1; id <= kMaxGroupId; id++)
    {
        mGroupLive[id] = IsGroupInUse(static_cast<uint8_t>(id));
    }
}

Error Registry::SubmitChange(const Change &aChange)
{
    // A commissioner's change: applied here at once, and queued to be
    // written to the Leader.

    Error error = kErrorNone;

    VerifyOrExit(mNumPendingChanges < kMaxPendingChanges, error = kErrorNoBufs);
    SuccessOrExit(error = ApplyChange(aChange, /* aAtLeader */ false));

    mPendingChanges[mNumPendingChanges++] = aChange;
    HandleContentChanged();

    if (mNumChangesInFlight == 0)
    {
        SendWrite();
    }

exit:
    return error;
}

Error Registry::SetMember(const Mac::ExtAddress &aEui64, uint8_t aGroupId, bool aSolo)
{
    Change change;

    change.mOp      = aSolo ? kOpSetSolo : kOpSet;
    change.mEui64   = aEui64;
    change.mGroupId = aGroupId;

    return SubmitChange(change);
}

Error Registry::RemoveMember(const Mac::ExtAddress &aEui64)
{
    Change change;

    change.mOp      = kOpRemove;
    change.mEui64   = aEui64;
    change.mGroupId = kUnboundGroupId;

    return SubmitChange(change);
}

Error Registry::RemoveGroup(uint8_t aGroupId)
{
    Change change;

    change.mOp = kOpRemoveGroup;
    change.mEui64.Clear();
    change.mGroupId = aGroupId;

    return SubmitChange(change);
}

Error Registry::MarkOnboarding(const Mac::ExtAddress &aEui64, uint8_t aGroupId)
{
    Change change;

    change.mOp      = kOpOnboarding;
    change.mEui64   = aEui64;
    change.mGroupId = aGroupId;

    return SubmitChange(change);
}

void Registry::HandleContentChanged(void)
{
    ApplyKeyGenerations();

    // Never save changes the Leader has not accepted yet.
    if (mNumPendingChanges == 0)
    {
        Save();
    }

    Reconcile();
}

void Registry::ApplyKeyGenerations(void)
{
    static_assert(kMaxGroupId == KeyManager::kMaxPans, "Group IDs must match the PAN key slots");

    Get<KeyManager>().SetGroupKeyGenerations(mGroupKeyGens);
}

void Registry::Reconcile(void)
{
    // Evicts every child on an end-device PAN that the registry does not
    // admit (any more): an offboarded or unbound device.

    VerifyOrExit(Get<KeyManager>().GetPanIdCount() > 0);

    // A node that never synchronized has nothing to judge by.
    VerifyOrExit((mVersion != 0) || HasAnyEntry());

    for (Child &child : Get<ChildTable>().Iterate(Child::kInStateValidOrRestoring))
    {
        if (Get<KeyManager>().IsEndDevicePan(child.GetPanId()) &&
            !IsChildAdmissible(child.GetPanId(), child.GetExtAddress()))
        {
            LogNote("Evicting child %s (PAN 0x%04x): not admitted by the registry",
                    child.GetExtAddress().ToString().AsCString(), child.GetPanId());
            Get<Mle::Mle>().RemoveNeighbor(child);
        }
    }

exit:
    return;
}

void Registry::TakeSnapshot(Snapshot &aSnapshot) const
{
    memcpy(aSnapshot.mEntries, mEntries, sizeof(mEntries));
    memcpy(aSnapshot.mGroupKeyGens, mGroupKeyGens, sizeof(mGroupKeyGens));
    aSnapshot.mVersion = mVersion;
}

void Registry::RestoreSnapshot(const Snapshot &aSnapshot)
{
    memcpy(mEntries, aSnapshot.mEntries, sizeof(mEntries));
    memcpy(mGroupKeyGens, aSnapshot.mGroupKeyGens, sizeof(mGroupKeyGens));
    mVersion = aSnapshot.mVersion;
}

void Registry::RemovePendingChanges(uint8_t aCount)
{
    aCount = Min(aCount, mNumPendingChanges);

    for (uint8_t i = aCount; i < mNumPendingChanges; i++)
    {
        mPendingChanges[i - aCount] = mPendingChanges[i];
    }

    mNumPendingChanges = static_cast<uint8_t>(mNumPendingChanges - aCount);
}

void Registry::ReapplyPendingChanges(void)
{
    // After a copy from the Leader replaced ours, changes of ours the
    // Leader has not accepted yet stay applied. A change that does not
    // apply on top of the new copy is dropped.

    uint8_t index = 0;

    while (index < mNumPendingChanges)
    {
        Error error = ApplyChange(mPendingChanges[index], /* aAtLeader */ false);

        if (error == kErrorNone)
        {
            index++;
            continue;
        }

        LogWarn("Dropping registry change %u: %s", index, ErrorToString(error));

        for (uint8_t i = static_cast<uint8_t>(index + 1); i < mNumPendingChanges; i++)
        {
            mPendingChanges[i - 1] = mPendingChanges[i];
        }

        mNumPendingChanges--;
    }
}

//---------------------------------------------------------------------------------------------------------------------
// Settings

void Registry::Save(void)
{
    // The header (format, version, key generations) and one record per
    // entry. The header is first written with version 0 (no entries),
    // so a reset in the middle of rewriting the entries restores an
    // empty registry (with its key generations) rather than a mix.

    Error           error;
    uint8_t         header[kSettingsHeaderSize];
    SettingsDriver &settings = Get<SettingsDriver>();

    header[0] = kSettingsFormat;
    LittleEndian::WriteUint32(0, &header[1]);
    memcpy(&header[1 + sizeof(uint32_t)], mGroupKeyGens, sizeof(mGroupKeyGens));

    SuccessOrExit(error = settings.Set(kSettingsKey, header, sizeof(header)));

    IgnoreError(settings.Delete(kEntriesSettingsKey));

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse())
        {
            SuccessOrExit(error = settings.Add(kEntriesSettingsKey, &entry, sizeof(Entry)));
        }
    }

    LittleEndian::WriteUint32(mVersion, &header[1]);
    SuccessOrExit(error = settings.Set(kSettingsKey, header, sizeof(header)));

exit:
    if (error != kErrorNone)
    {
        LogWarn("Failed to save the registry: %s", ErrorToString(error));
    }
}

void Registry::Restore(void)
{
    uint8_t  header[kSettingsHeaderSize];
    uint16_t length = sizeof(header);
    uint8_t  count  = 0;

    if (Get<SettingsDriver>().Get(kSettingsKey, header, &length) != kErrorNone)
    {
        MigrateLegacySettings();
        ExitNow();
    }

    VerifyOrExit((length == kSettingsHeaderSize) && (header[0] == kSettingsFormat));

    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    mVersion = LittleEndian::ReadUint32(&header[1]);
    memcpy(mGroupKeyGens, &header[1 + sizeof(uint32_t)], sizeof(mGroupKeyGens));
    mGroupKeyGens[0] = 0;

    // Version 0 is a registry that was being rewritten (or never had a
    // change): it has no entries.
    if (mVersion != 0)
    {
        for (int index = 0; count < kMaxEntries; index++)
        {
            Entry    entry;
            uint16_t entryLength = sizeof(Entry);

            if (Get<SettingsDriver>().Get(kEntriesSettingsKey, index, &entry, &entryLength) != kErrorNone)
            {
                break;
            }

            if ((entryLength != sizeof(Entry)) || !IsValidEntry(entry) || (FindEntry(entry.GetEui64()) != nullptr))
            {
                continue;
            }

            mEntries[count++] = entry;
        }
    }

    SyncLiveGroups();
    ApplyKeyGenerations();

    LogInfo("Restored registry version %lu, %u devices", ToUlong(mVersion), count);

exit:
    return;
}

void Registry::MigrateLegacySettings(void)
{
    // The earlier format: one record `version(4, LE) | key generations(65) | entries`, each entry
    // `EUI-64(8) | groupId(1) | flags(1)`. Entries are converted as not onboarded.

    uint8_t  buffer[sizeof(uint32_t) + kMaxGroupId + 1 + kMaxEntries * kLegacyEntrySize];
    uint16_t length = sizeof(buffer);
    uint8_t  count  = 0;

    SuccessOrExit(Get<SettingsDriver>().Get(kLegacySettingsKey, buffer, &length));
    VerifyOrExit(length >= sizeof(uint32_t) + sizeof(mGroupKeyGens));
    length = Min<uint16_t>(length, static_cast<uint16_t>(sizeof(buffer)));

    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    mVersion = LittleEndian::ReadUint32(buffer);
    memcpy(mGroupKeyGens, &buffer[sizeof(uint32_t)], sizeof(mGroupKeyGens));
    mGroupKeyGens[0] = 0;

    for (uint16_t offset = sizeof(uint32_t) + sizeof(mGroupKeyGens);
         (offset + kLegacyEntrySize <= length) && (count < kMaxEntries); offset += kLegacyEntrySize)
    {
        Entry entry;

        entry.Clear();
        memcpy(entry.mEui64.m8, &buffer[offset], sizeof(entry.mEui64.m8));
        entry.mGroupId = buffer[offset + sizeof(entry.mEui64.m8)];
        entry.SetSolo((buffer[offset + sizeof(entry.mEui64.m8) + 1] & 1) != 0);

        if (!IsValidEntry(entry) || (FindEntry(entry.GetEui64()) != nullptr))
        {
            continue;
        }

        mEntries[count++] = entry;
    }

    if ((mVersion == 0) && (count > 0))
    {
        mVersion = 1;
    }

    SyncLiveGroups();
    ApplyKeyGenerations();
    Save();
    IgnoreError(Get<SettingsDriver>().Delete(kLegacySettingsKey));

    LogNote("Migrated the registry (version %lu, %u devices) to the new settings format", ToUlong(mVersion), count);

exit:
    return;
}

//---------------------------------------------------------------------------------------------------------------------
// Announcement (Network Data)

void Registry::RemoveInfrastructureData(uint8_t *aNetworkData, uint8_t &aLength)
{
    uint8_t *cur = aNetworkData;
    uint8_t *end = aNetworkData + aLength;

    while (cur + sizeof(NetworkData::NetworkDataTlv) <= end)
    {
        NetworkData::NetworkDataTlv *tlv  = reinterpret_cast<NetworkData::NetworkDataTlv *>(cur);
        uint8_t                      size = tlv->GetSize();

        VerifyOrExit(cur + size <= end);

        if ((tlv->GetType() == NetworkData::NetworkDataTlv::kTypeCommissioningData) ||
            ((tlv->GetType() == NetworkData::NetworkDataTlv::kTypeService) &&
             (NetworkData::As<NetworkData::ServiceTlv>(tlv)->GetEnterpriseNumber() == kEnterpriseNumber)))
        {
            memmove(cur, cur + size, static_cast<size_t>(end - (cur + size)));
            end -= size;
            aLength -= size;
            continue;
        }

        cur += size;
    }

exit:
    return;
}

void Registry::UpdateAnnouncement(void)
{
    // The Leader announces {version, hash}; any other node withdraws an
    // announcement it made while it was Leader.

    NetworkData::ServiceData serviceData;
    uint8_t                  serviceDataBytes = kServiceData;

    serviceData.Init(&serviceDataBytes, sizeof(serviceDataBytes));

    if (Get<Mle::Mle>().IsLeader())
    {
        uint16_t                hash = GetHash();
        uint8_t                 serverDataBytes[sizeof(uint32_t) + sizeof(uint16_t)];
        NetworkData::ServerData serverData;

        VerifyOrExit(!mIsPublished || (mPublishedVersion != mVersion) || (mPublishedHash != hash));

        BigEndian::WriteUint32(mVersion, serverDataBytes);
        BigEndian::WriteUint16(hash, &serverDataBytes[sizeof(uint32_t)]);
        serverData.Init(serverDataBytes, sizeof(serverDataBytes));

        SuccessOrExit(Get<NetworkData::Local>().AddService(kEnterpriseNumber, serviceData, /* aServerStable */ false,
                                                            serverData));
        Get<NetworkData::Notifier>().HandleServerDataUpdated();

        mIsPublished      = true;
        mPublishedVersion = mVersion;
        mPublishedHash    = hash;
        LogInfo("Announced registry version %lu (hash 0x%04x)", ToUlong(mVersion), hash);
    }
    else if (mIsPublished)
    {
        IgnoreError(Get<NetworkData::Local>().RemoveService(kEnterpriseNumber, serviceData));
        Get<NetworkData::Notifier>().HandleServerDataUpdated();
        mIsPublished = false;
    }

exit:
    return;
}

bool Registry::FindAnnouncement(uint32_t &aVersion, uint16_t &aHash) const
{
    // Only the current Leader's announcement counts: a former Leader's
    // may still be in the Network Data for a while.

    bool                       found        = false;
    NetworkData::Iterator      iterator     = NetworkData::kIteratorInit;
    uint16_t                   leaderRloc16 = Get<Mle::Mle>().GetLeaderRloc16();
    NetworkData::ServiceConfig config;

    while (Get<NetworkData::Leader>().GetNext(iterator, config) == kErrorNone)
    {
        NetworkData::ServerData serverData;

        if ((config.mEnterpriseNumber != kEnterpriseNumber) || (config.mServiceDataLength != 1) ||
            (config.mServiceData[0] != kServiceData) || (config.GetRloc16() != leaderRloc16))
        {
            continue;
        }

        config.GetServerConfig().GetServerData(serverData);

        if (serverData.GetLength() >= sizeof(uint32_t) + sizeof(uint16_t))
        {
            aVersion = BigEndian::ReadUint32(serverData.GetBytes());
            aHash    = BigEndian::ReadUint16(serverData.GetBytes() + sizeof(uint32_t));
            found    = true;
            break;
        }
    }

    return found;
}

void Registry::CheckAnnouncement(void)
{
    // Compares the Leader's announcement with this copy: fetches the
    // Leader's copy if it is newer, or tells the Leader about ours if
    // ours is newer.

    uint32_t version;
    uint16_t hash;
    uint16_t myHash;

    VerifyOrExit(!Get<Mle::Mle>().IsLeader() && Get<Mle::Mle>().IsAttached());

    // Our own changes (not yet accepted) and a fetch under way come first.
    VerifyOrExit((mNumPendingChanges == 0) && !mFetchInFlight && !mFetchNeeded);
    VerifyOrExit(FindAnnouncement(version, hash));

    myHash = GetHash();
    VerifyOrExit((version != mVersion) || (hash != myHash));

    // The copy we adopted from the Leader is the announced one (even if
    // its key generations were merged with newer ones of ours). If some
    // of ours were newer, the Leader must take them.
    if (mSyncedValid && (version == mSyncedVersion) && (hash == mSyncedHash))
    {
        if (mGensAhead)
        {
            SendNotify();
        }

        ExitNow();
    }

    if (IsNewer(version, hash, mVersion, myHash))
    {
        StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
    }
    else
    {
        SendNotify();
    }

exit:
    return;
}

void Registry::HandleNotifierEvents(Events aEvents)
{
    bool isLeader;

    VerifyOrExit(aEvents.ContainsAny(kEventThreadRoleChanged | kEventThreadNetdataChanged |
                                     kEventThreadPartitionIdChanged));

    isLeader = Get<Mle::Mle>().IsLeader();

    if (isLeader != mIsLeader)
    {
        mIsLeader = isLeader;

        if (isLeader)
        {
            BecomeLeader();
        }
        else
        {
            StepDown();
        }
    }

    VerifyOrExit(Get<Mle::Mle>().IsAttached());

    UpdateAnnouncement();
    CheckAnnouncement();

    // Pending attach reports and writes were waiting for the network.
    SendAttach();
    SendWrite();

exit:
    return;
}

void Registry::HandleTimer(void)
{
    if (mFetchNeeded)
    {
        SendFetch();
    }
    else if ((mNumPendingChanges > 0) && (mNumChangesInFlight == 0))
    {
        SendWrite();
    }
    else
    {
        CheckAnnouncement();
    }
}

//---------------------------------------------------------------------------------------------------------------------
// Fetching (paged)

Error Registry::ReadPage(const Coap::Message &aMessage, Page &aPage) const
{
    Error error;

    SuccessOrExit(error = Tlv::Find<VersionTlv>(aMessage, aPage.mVersion));
    SuccessOrExit(error = Tlv::Find<HashTlv>(aMessage, aPage.mHash));
    SuccessOrExit(error = Tlv::Find<TotalTlv>(aMessage, aPage.mTotal));
    SuccessOrExit(error = Tlv::Find<OffsetTlv>(aMessage, aPage.mOffset));

    VerifyOrExit(aPage.mTotal <= kMaxEntries, error = kErrorParse);

    SuccessOrExit(error = Tlv::FindTlvValueOffsetRange(aMessage, kGenerationsTlv, aPage.mGensRange));
    VerifyOrExit(aPage.mGensRange.GetLength() >= kMaxGroupId, error = kErrorParse);

    SuccessOrExit(error = Tlv::FindTlvValueOffsetRange(aMessage, kEntriesTlv, aPage.mEntriesRange));
    VerifyOrExit(aPage.mEntriesRange.GetLength() % sizeof(Entry) == 0, error = kErrorParse);
    VerifyOrExit(aPage.mEntriesRange.GetLength() / sizeof(Entry) <= kEntriesPerPage, error = kErrorParse);
    VerifyOrExit(aPage.mOffset + aPage.mEntriesRange.GetLength() / sizeof(Entry) <= aPage.mTotal, error = kErrorParse);

exit:
    return error;
}

void Registry::StartFetch(bool aFromLeader, uint16_t aRloc16, bool aHasExpected, uint32_t aVersion, uint16_t aHash)
{
    mFetchFromLeader = aFromLeader;
    mFetchPeerRloc16 = aRloc16;
    mFetchExpected   = aHasExpected;
    mFetchVersion    = aVersion;
    mFetchHash       = aHash;
    mFetchCount      = 0;
    mFetchTotal      = 0;
    mFetchRestarts   = 0;

    // A fetch from the Leader is retried until it succeeds.
    mFetchNeeded = aFromLeader;

    SendFetch();
}

void Registry::SendFetch(void)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(!mFetchInFlight);

    if (mFetchFromLeader)
    {
        // The Leader's own copy is the Leader's: nothing to fetch.
        if (Get<Mle::Mle>().IsLeader())
        {
            mFetchNeeded = false;
            ExitNow();
        }

        // A write in flight finishes first (its response resumes this).
        VerifyOrExit(mNumChangesInFlight == 0);
    }
    else
    {
        VerifyOrExit(Get<Mle::Mle>().IsLeader());
    }

    VerifyOrExit(Get<Mle::Mle>().IsAttached(), error = kErrorInvalidState);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistryGet);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<OffsetTlv>(*message, mFetchCount));

    if (mFetchFromLeader)
    {
        SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleFetchResponse, this));
    }
    else
    {
        SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToRloc(*message, mFetchPeerRloc16, HandleFetchResponse,
                                                                   this));
    }

    message        = nullptr;
    mFetchInFlight = true;
    LogInfo("Fetching the registry from %s (offset %u)", mFetchFromLeader ? "the Leader" : "a router", mFetchCount);

exit:
    FreeMessage(message);

    if ((error != kErrorNone) && mFetchFromLeader)
    {
        mTimer.Start(kRetryDelay);
    }
}

void Registry::HandleFetchResponse(Coap::Msg *aMsg, Error aResult)
{
    Error   error = aResult;
    Page    page;
    uint8_t numEntries = 0;

    VerifyOrExit(mFetchInFlight, error = kErrorNone);
    mFetchInFlight = false;

    SuccessOrExit(error);
    VerifyOrExit(aMsg->GetCode() == Coap::kCodeChanged, error = kErrorFailed);
    SuccessOrExit(error = ReadPage(aMsg->mMessage, page));

    if (page.mOffset == 0)
    {
        // The first page: the content starts here.
        VerifyOrExit(!mFetchExpected || ((page.mVersion == mFetchVersion) && (page.mHash == mFetchHash)),
                     error = kErrorAbort);

        mFetchVersion  = page.mVersion;
        mFetchHash     = page.mHash;
        mFetchTotal    = page.mTotal;
        mFetchCount    = 0;
        mFetchExpected = false;
        ClearAllBytes(mFetched);
    }
    else if ((page.mVersion != mFetchVersion) || (page.mHash != mFetchHash) || (page.mTotal != mFetchTotal) ||
             (page.mOffset != mFetchCount))
    {
        // The source changed between pages: start over.
        mFetchCount = 0;
        VerifyOrExit(mFetchFromLeader && (mFetchRestarts < kMaxFetchRestarts), error = kErrorAbort);
        mFetchRestarts++;
        SendFetch();
        ExitNow();
    }

    SuccessOrExit(error = aMsg->mMessage.Read(page.mGensRange.GetOffset(), &mFetched.mGroupKeyGens[1], kMaxGroupId));

    numEntries = static_cast<uint8_t>(page.mEntriesRange.GetLength() / sizeof(Entry));

    for (uint8_t i = 0; i < numEntries; i++)
    {
        Entry &entry = mFetched.mEntries[mFetchCount];

        SuccessOrExit(error = aMsg->mMessage.Read(
                          static_cast<uint16_t>(page.mEntriesRange.GetOffset() + i * sizeof(Entry)), entry));
        VerifyOrExit(IsValidEntry(entry), error = kErrorParse);

        for (uint8_t j = 0; j < mFetchCount; j++)
        {
            VerifyOrExit(mFetched.mEntries[j].GetEui64() != entry.GetEui64(), error = kErrorParse);
        }

        mFetchCount++;
    }

    if (mFetchCount < mFetchTotal)
    {
        // More pages.
        VerifyOrExit(numEntries > 0, error = kErrorParse);
        SendFetch();
        ExitNow();
    }

    // Complete: check the content is what the source's hash says.
    VerifyOrExit(ComputeHash(mFetched.mEntries, mFetched.mGroupKeyGens) == mFetchHash, error = kErrorParse);
    mFetched.mVersion = mFetchVersion;
    mFetchCount       = 0;
    mFetchRestarts    = 0;

    if (mFetchFromLeader)
    {
        AdoptFetched();
    }
    else if (Get<Mle::Mle>().IsLeader() && IsNewer(mFetched.mVersion, mFetchHash, mVersion, GetHash()))
    {
        // A router's copy newer than ours (we are the Leader).
        AdoptFetched();
    }
    else if (Get<Mle::Mle>().IsLeader() && MergeNewerGenerations(mFetched.mGroupKeyGens))
    {
        // Not newer, but some of its key generations are: take those.
        LogInfo("Took newer key generations from a router's registry");
        CommitLeaderChange();
    }
    else
    {
        LogInfo("Router's registry (version %lu) is not newer than ours", ToUlong(mFetched.mVersion));
    }

exit:
    if (error != kErrorNone)
    {
        LogWarn("Registry fetch failed: %s", ErrorToString(error));
        mFetchCount    = 0;
        mFetchRestarts = 0;

        if (mFetchFromLeader)
        {
            mTimer.Start(kRetryDelay);
        }
    }

    if (!mFetchInFlight && !mFetchNeeded && (mNumPendingChanges > 0) && (mNumChangesInFlight == 0))
    {
        SendWrite();
    }
}

void Registry::AdoptFetched(void)
{
    // Entries and version are the source's. A key generation never goes
    // back: the newer one of ours and the source's is kept. If ours was
    // newer for some group, the source is told (a router tells the
    // Leader with `c/mn`), so every node ends up with the same keys.

    mGensAhead = false;

    for (uint16_t id = 1; id <= kMaxGroupId; id++)
    {
        if (IsNewerGeneration(mGroupKeyGens[id], mFetched.mGroupKeyGens[id]))
        {
            mGensAhead = true;
        }
        else
        {
            mGroupKeyGens[id] = mFetched.mGroupKeyGens[id];
        }
    }

    memcpy(mEntries, mFetched.mEntries, sizeof(mEntries));
    mVersion     = mFetched.mVersion;
    mFetchNeeded = false;
    SyncLiveGroups();

    if (mFetchFromLeader)
    {
        mSyncedValid   = true;
        mSyncedVersion = mFetchVersion;
        mSyncedHash    = mFetchHash;
    }
    else
    {
        // The Leader took a router's copy: its own version is newer than
        // every copy out there (including that router's, whose hash may
        // differ by merged key generations), so every router fetches it.
        mVersion++;
        mGensAhead = false;
    }

    ReapplyPendingChanges();

    LogInfo("Adopted registry version %lu (hash 0x%04x)", ToUlong(mVersion), GetHash());

    HandleContentChanged();

    if (Get<Mle::Mle>().IsLeader())
    {
        StartSlotTimers();
        UpdateAnnouncement();
        UpdateLeaderTimer();
    }
}

//---------------------------------------------------------------------------------------------------------------------
// Writes (commissioner)

void Registry::SendWrite(void)
{
#if OPENTHREAD_CONFIG_COMMISSIONER_ENABLE
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;
    uint8_t        numChanges;

    VerifyOrExit((mNumPendingChanges > 0) && (mNumChangesInFlight == 0) && !mFetchInFlight && !mFetchNeeded);
    VerifyOrExit(Get<Mle::Mle>().IsAttached(), error = kErrorInvalidState);

    if (!Get<MeshCoP::Commissioner>().IsActive())
    {
        // Only the active commissioner may write: drop the changes and
        // resynchronize with the Leader.
        LogWarn("Commissioner not active: dropping %u registry change(s)", mNumPendingChanges);
        RemovePendingChanges(mNumPendingChanges);
        StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
        ExitNow();
    }

    numChanges = mNumPendingChanges;

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistrySet);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<MeshCoP::CommissionerSessionIdTlv>(
                      *message, Get<MeshCoP::Commissioner>().GetSessionId()));
    SuccessOrExit(error = Tlv::Append<VersionTlv>(*message, mVersion));
    SuccessOrExit(error = Tlv::AppendTlv(*message, kChangesTlv, mPendingChanges, numChanges * sizeof(Change)));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleWriteResponse, this));
    message = nullptr;

    mNumChangesInFlight = numChanges;
    LogInfo("Writing %u registry change(s) to the Leader (version %lu)", numChanges, ToUlong(mVersion));

exit:
    FreeMessage(message);

    if ((error != kErrorNone) && (mNumPendingChanges > 0))
    {
        mTimer.Start(kRetryDelay);
    }
#else
    // Without a commissioner, nothing writes to the registry.
    mNumPendingChanges = 0;
#endif
}

void Registry::HandleWriteResponse(Coap::Msg *aMsg, Error aResult)
{
    uint8_t  numSent = mNumChangesInFlight;
    uint8_t  status;
    uint32_t version;
    uint16_t hash;

    VerifyOrExit(numSent > 0);
    mNumChangesInFlight = 0;

    if ((aResult != kErrorNone) || (aMsg->GetCode() != Coap::kCodeChanged) ||
        (Tlv::Find<StatusTlv>(aMsg->mMessage, status) != kErrorNone))
    {
        LogWarn("Registry write failed (%s), retrying", ErrorToString(aResult));
        mTimer.Start(kRetryDelay);
        ExitNow();
    }

    switch (status)
    {
    case kStatusAccept:
        // Accepted: the Leader's copy now holds them.
        RemovePendingChanges(numSent);

        if ((Tlv::Find<VersionTlv>(aMsg->mMessage, version) == kErrorNone) &&
            (Tlv::Find<HashTlv>(aMsg->mMessage, hash) == kErrorNone))
        {
            mVersion = version;

            if (mNumPendingChanges == 0)
            {
                if (hash == GetHash())
                {
                    // Our copy is the Leader's.
                    SyncLiveGroups();
                    mSyncedValid   = true;
                    mSyncedVersion = version;
                    mSyncedHash    = hash;
                    HandleContentChanged();
                }
                else
                {
                    // The Leader's copy differs from ours (key generations
                    // of freed groups, bindings): take it.
                    StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
                }
            }
        }
        else
        {
            StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
        }

        LogInfo("Registry write accepted (version %lu)", ToUlong(mVersion));
        SendWrite();
        break;

    case kStatusRejectStale:
        // Someone else changed the registry: fetch it, then retry.
        LogNote("Registry write: stale version");

        if (Get<Mle::Mle>().IsLeader())
        {
            // Our copy is the Leader's: just write again on its version.
            SendWrite();
        }
        else
        {
            StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
        }

        break;

    case kStatusRejectBusy:
        LogInfo("Registry write: the Leader is synchronizing, retrying");
        mTimer.Start(kRetryDelay);
        break;

    default:
        // Rejected (not the active commissioner, or a change can't be
        // applied): drop it and take the Leader's copy back (the local
        // copy has the rejected changes applied, and is not saved).
        LogWarn("Registry write rejected (status %u): dropping %u change(s)", status, numSent);
        RemovePendingChanges(numSent);

        if (Get<Mle::Mle>().IsLeader())
        {
            SendWrite();
        }
        else
        {
            StartFetch(/* aFromLeader */ true, kLeaderRloc16Marker, /* aHasExpected */ false, 0, 0);
        }

        break;
    }

exit:
    return;
}

//---------------------------------------------------------------------------------------------------------------------
// Router notification of a newer copy

void Registry::SendNotify(void)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(!mNotifyInFlight);
    VerifyOrExit(TimerMilli::GetNow() >= mNotifyAllowedTime);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistryNotify);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<VersionTlv>(*message, mVersion));
    SuccessOrExit(error = Tlv::Append<HashTlv>(*message, GetHash()));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleNotifyResponse, this));
    message = nullptr;

    mNotifyInFlight    = true;
    mNotifyAllowedTime = TimerMilli::GetNow() + kNotifyInterval;
    mNotifyTimer.Start(kNotifyInterval);
    LogInfo("Telling the Leader about registry version %lu (hash 0x%04x)", ToUlong(mVersion), GetHash());

exit:
    FreeMessage(message);

    if (error != kErrorNone)
    {
        LogWarn("Failed to notify the Leader: %s", ErrorToString(error));
    }
}

void Registry::HandleNotifyResponse(Coap::Msg *aMsg, Error aResult)
{
    OT_UNUSED_VARIABLE(aMsg);
    OT_UNUSED_VARIABLE(aResult);

    // Whether the Leader fetches our copy shows in its next announcement.
    mNotifyInFlight = false;
}

void Registry::HandleNotifyTimer(void) { CheckAnnouncement(); }

//---------------------------------------------------------------------------------------------------------------------
// Attach reports (router side)

void Registry::HandleChildAttached(Mac::PanId aPanId, const Mac::ExtAddress &aExtAddress)
{
    uint8_t groupId = Get<KeyManager>().GetGroupIdForPan(aPanId);

    VerifyOrExit(groupId != kUnboundGroupId);

    // Already bound to this group.
    VerifyOrExit(FindBoundEntry(groupId, aExtAddress) == nullptr);

    if (Get<Mle::Mle>().IsLeader())
    {
        ProcessAttachReport(groupId, aExtAddress);
        ExitNow();
    }

    for (uint8_t i = 0; i < mNumAttachQueued; i++)
    {
        VerifyOrExit((mAttachQueue[i].mPanId != aPanId) || (mAttachQueue[i].mExtAddress != aExtAddress));
    }

    if (mNumAttachQueued >= kMaxAttachQueue)
    {
        LogWarn("Attach report queue full: dropping the report of %s", aExtAddress.ToString().AsCString());
        ExitNow();
    }

    mAttachQueue[mNumAttachQueued].mPanId      = aPanId;
    mAttachQueue[mNumAttachQueued].mExtAddress = aExtAddress;
    mAttachQueue[mNumAttachQueued].mAttempts   = 0;
    mNumAttachQueued++;

    SendAttach();

exit:
    return;
}

void Registry::SendAttach(void)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit((mNumAttachQueued > 0) && !mAttachInFlight);
    VerifyOrExit(Get<Mle::Mle>().IsAttached() && !Get<Mle::Mle>().IsLeader(), error = kErrorInvalidState);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistryAttach);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<PanIdTlv>(*message, mAttachQueue[0].mPanId));
    SuccessOrExit(error = Tlv::Append<ExtAddressTlv>(*message, mAttachQueue[0].mExtAddress));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleAttachResponse, this));
    message = nullptr;

    mAttachInFlight = true;
    LogInfo("Reporting child %s (PAN 0x%04x) to the Leader", mAttachQueue[0].mExtAddress.ToString().AsCString(),
            mAttachQueue[0].mPanId);

exit:
    FreeMessage(message);

    if (error == kErrorInvalidState)
    {
        // Not attached (or became the Leader): the reports wait (or are
        // dropped when this node is the Leader).
        if (Get<Mle::Mle>().IsLeader())
        {
            while (mNumAttachQueued > 0)
            {
                ProcessAttachReport(Get<KeyManager>().GetGroupIdForPan(mAttachQueue[0].mPanId),
                                    mAttachQueue[0].mExtAddress);
                FinishAttachAttempt(/* aSuccess */ true);
            }
        }
        else
        {
            mAttachTimer.Start(kRetryDelay);
        }
    }
    else if (error != kErrorNone)
    {
        FinishAttachAttempt(/* aSuccess */ false);
    }
}

void Registry::FinishAttachAttempt(bool aSuccess)
{
    mAttachInFlight = false;

    VerifyOrExit(mNumAttachQueued > 0);

    if (!aSuccess)
    {
        mAttachQueue[0].mAttempts++;

        if (mAttachQueue[0].mAttempts < kMaxAttachAttempts)
        {
            mAttachTimer.Start(kRetryDelay);
            ExitNow();
        }

        LogWarn("Giving up reporting child %s", mAttachQueue[0].mExtAddress.ToString().AsCString());
    }

    for (uint8_t i = 1; i < mNumAttachQueued; i++)
    {
        mAttachQueue[i - 1] = mAttachQueue[i];
    }

    mNumAttachQueued--;

    if (mNumAttachQueued > 0)
    {
        SendAttach();
    }

exit:
    return;
}

void Registry::HandleAttachResponse(Coap::Msg *aMsg, Error aResult)
{
    VerifyOrExit(mAttachInFlight);
    FinishAttachAttempt((aResult == kErrorNone) && (aMsg->GetCode() == Coap::kCodeChanged));

exit:
    return;
}

void Registry::HandleAttachTimer(void)
{
    mAttachInFlight = false;
    SendAttach();
}

//---------------------------------------------------------------------------------------------------------------------
// Leader

void Registry::BecomeLeader(void)
{
    // This node is the Leader: its copy is authoritative. For a short
    // time commissioner writes are rejected, so that newer copies held
    // by routers (reported with `c/mn`) arrive first.

    mFetchInFlight   = false;
    mFetchNeeded     = false;
    mFetchCount      = 0;
    mNotifyInFlight  = false;
    mSyncedValid     = false;
    mAttachInFlight  = false;
    mNumAttachQueued = 0;
    mNotifyTimer.Stop();
    mAttachTimer.Stop();

    for (RecentBind &recent : mRecentBinds)
    {
        recent.Clear();
    }

    for (BufferedReport &report : mBufferedReports)
    {
        report.Clear();
    }

    mInSyncWindow  = true;
    mSyncWindowEnd = TimerMilli::GetNow() + kSyncWindow;

    if (ReleaseFreedGroups())
    {
        mVersion++;
        HandleContentChanged();
    }

    StartSlotTimers();
    UpdateLeaderTimer();

    LogInfo("Leader: registry version %lu, accepting writes in %lu s", ToUlong(mVersion),
            ToUlong(kSyncWindow / Time::kOneSecondInMsec));
}

void Registry::StepDown(void)
{
    mInSyncWindow   = false;
    mFetchInFlight  = false;
    mFetchCount     = 0;
    mSyncedValid    = false;
    mNotifyInFlight = false;
    mLeaderTimer.Stop();

    // Allow telling the new Leader about our copy at once.
    mNotifyAllowedTime = TimerMilli::GetNow();

    for (BufferedReport &report : mBufferedReports)
    {
        report.Clear();
    }
}

void Registry::CommitLeaderChange(void)
{
    // The Leader's copy changed (a write, a binding, a closed slot).

    IgnoreReturnValue(ReleaseFreedGroups());
    mVersion++;
    HandleContentChanged();
    UpdateAnnouncement();
    UpdateLeaderTimer();
}

void Registry::StartSlotTimers(void)
{
    TimeMilli now = TimerMilli::GetNow();

    for (uint8_t i = 0; i < kMaxEntries; i++)
    {
        mSlotOpenTime[i] = now;
    }
}

void Registry::UpdateLeaderTimer(void)
{
    bool      haveTime = false;
    TimeMilli earliest(0);

    VerifyOrExit(Get<Mle::Mle>().IsLeader(), mLeaderTimer.Stop());

    if (mInSyncWindow)
    {
        earliest = mSyncWindowEnd;
        haveTime = true;
    }

    for (uint8_t i = 0; i < kMaxEntries; i++)
    {
        if (mEntries[i].IsInUse() && mEntries[i].IsOnboardingSlotOpen())
        {
            TimeMilli closeTime = mSlotOpenTime[i] + kSlotLifetime;

            if (!haveTime || (closeTime < earliest))
            {
                earliest = closeTime;
                haveTime = true;
            }
        }
    }

    if (haveTime)
    {
        mLeaderTimer.FireAt(earliest);
    }
    else
    {
        mLeaderTimer.Stop();
    }

exit:
    return;
}

void Registry::HandleLeaderTimer(void)
{
    TimeMilli now     = TimerMilli::GetNow();
    bool      changed = false;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());

    if (mInSyncWindow && (now >= mSyncWindowEnd))
    {
        mInSyncWindow = false;
        LogInfo("Leader: accepting registry writes");

        if (MatchBufferedReports())
        {
            changed = true;
        }
    }

    if (CloseExpiredSlots())
    {
        changed = true;
    }

    if (changed)
    {
        CommitLeaderChange();
    }
    else
    {
        UpdateLeaderTimer();
    }

exit:
    return;
}

bool Registry::CloseExpiredSlots(void)
{
    bool      changed = false;
    TimeMilli now     = TimerMilli::GetNow();

    for (uint8_t i = 0; i < kMaxEntries; i++)
    {
        if (mEntries[i].IsInUse() && mEntries[i].IsOnboardingSlotOpen() && (now >= mSlotOpenTime[i] + kSlotLifetime))
        {
            mEntries[i].SetSlotOpen(false);
            changed = true;
            LogNote("Onboarding slot of %s closed: no device attached",
                    mEntries[i].GetEui64().ToString().AsCString());
        }
    }

    return changed;
}

void Registry::ProcessAttachReport(uint8_t aGroupId, const Mac::ExtAddress &aExtAddress)
{
    // A router reports a child on an end-device PAN. Called at the Leader.

    TimeMilli       now     = TimerMilli::GetNow();
    bool            changed = false;
    Entry          *openEntry;
    BufferedReport *target = nullptr;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());
    VerifyOrExit((aGroupId != kUnboundGroupId) && (aGroupId <= kMaxGroupId));

    // Already bound.
    VerifyOrExit(FindBoundEntry(aGroupId, aExtAddress) == nullptr);

    if (!mInSyncWindow && (CountOpenSlots(aGroupId, openEntry) == 0))
    {
        RecentBind &recent = mRecentBinds[aGroupId];

        if (recent.mValid && ((now - recent.mTime) < kSlotLifetime) && (recent.mExtAddress != aExtAddress))
        {
            // A second device attached on the group after one was bound
            // in the same onboarding: we can't tell which one was meant.
            Entry *bound = FindBoundEntry(aGroupId, recent.mExtAddress);

            if (bound != nullptr)
            {
                LogWarn("Ambiguous onboarding on group %u: %s attached after %s was bound; cleared the binding of %s, "
                        "onboard it again",
                        aGroupId, aExtAddress.ToString().AsCString(), recent.mExtAddress.ToString().AsCString(),
                        bound->GetEui64().ToString().AsCString());
                bound->mExtAddress.Clear();
                changed = true;
            }

            recent.Clear();
            ExitNow();
        }
    }

    // Remember the report until a slot matches it.
    for (BufferedReport &report : mBufferedReports)
    {
        if ((report.mGroupId != kUnboundGroupId) && ((now - report.mTime) >= kSlotLifetime))
        {
            report.Clear();
        }

        if ((report.mGroupId == aGroupId) && (report.mExtAddress == aExtAddress))
        {
            target = &report;
            break;
        }
    }

    if (target == nullptr)
    {
        for (BufferedReport &report : mBufferedReports)
        {
            if (report.mGroupId == kUnboundGroupId)
            {
                target = &report;
                break;
            }

            if ((target == nullptr) || ((now - report.mTime) > (now - target->mTime)))
            {
                target = &report;
            }
        }
    }

    if (target != nullptr)
    {
        target->mGroupId    = aGroupId;
        target->mExtAddress = aExtAddress;
        target->mTime       = now;
    }

    if (!mInSyncWindow && MatchBufferedReports())
    {
        changed = true;
    }

exit:
    if (changed)
    {
        CommitLeaderChange();
    }
}

bool Registry::MatchBufferedReports(void)
{
    // Binds a buffered attach report to the entry whose onboarding slot
    // is open on its group, if exactly one report and one slot are
    // there. Several of either are ambiguous: the slots are closed and
    // nothing is bound (the devices are evicted as not admitted).

    bool      changed = false;
    TimeMilli now     = TimerMilli::GetNow();

    for (BufferedReport &report : mBufferedReports)
    {
        if ((report.mGroupId != kUnboundGroupId) && ((now - report.mTime) >= kSlotLifetime))
        {
            report.Clear();
        }
    }

    for (BufferedReport &report : mBufferedReports)
    {
        uint8_t groupId    = report.mGroupId;
        uint8_t numReports = 0;
        uint8_t numOpen;
        Entry  *openEntry;

        if (groupId == kUnboundGroupId)
        {
            continue;
        }

        numOpen = CountOpenSlots(groupId, openEntry);

        if (numOpen == 0)
        {
            // No slot (yet): the report waits.
            continue;
        }

        for (const BufferedReport &other : mBufferedReports)
        {
            if (other.mGroupId == groupId)
            {
                numReports++;
            }
        }

        if ((numOpen == 1) && (numReports == 1))
        {
            RecentBind &recent = mRecentBinds[groupId];

            openEntry->mExtAddress = report.mExtAddress;
            openEntry->SetSlotOpen(false);

            recent.mValid      = true;
            recent.mExtAddress = report.mExtAddress;
            recent.mTime       = now;

            LogInfo("%s bound to %s on group %u", report.mExtAddress.ToString().AsCString(),
                    openEntry->GetEui64().ToString().AsCString(), groupId);
        }
        else
        {
            LogWarn("Ambiguous onboarding on group %u (%u device(s) attached, %u slot(s) open, first %s): nothing "
                    "bound, onboard again",
                    groupId, numReports, numOpen, openEntry->GetEui64().ToString().AsCString());

            for (Entry &entry : mEntries)
            {
                if (entry.IsInUse() && (entry.GetOnboardedGroupId() == groupId))
                {
                    entry.SetSlotOpen(false);
                }
            }
        }

        changed = true;

        for (BufferedReport &other : mBufferedReports)
        {
            if (other.mGroupId == groupId)
            {
                other.Clear();
            }
        }
    }

    return changed;
}

//---------------------------------------------------------------------------------------------------------------------
// TMF handlers

template <> void Registry::HandleTmf<kUriMultiPanRegistryGet>(Coap::Msg &aMsg)
{
    // Any router (not only the Leader) answers, so that the Leader can
    // fetch a newer copy from a router.

    Coap::Message *response = nullptr;
    uint16_t       offset   = 0;
    uint16_t       total    = 0;
    uint16_t       index    = 0;
    uint8_t        numEntries;
    uint8_t        numSent = 0;

    VerifyOrExit(!aMsg.mMessageInfo.IsHostInterface());
    VerifyOrExit(Get<Mle::Mle>().IsAttached());

    // The offset is optional (the first page without it).
    IgnoreError(Tlv::Find<OffsetTlv>(aMsg.mMessage, offset));

    for (const Entry &entry : mEntries)
    {
        total += entry.IsInUse() ? 1 : 0;
    }

    offset     = Min(offset, total);
    numEntries = static_cast<uint8_t>(Min<uint16_t>(static_cast<uint16_t>(total - offset), kEntriesPerPage));

    response = Get<Tmf::Agent>().AllocateAndInitPriorityResponseFor(aMsg.mMessage);
    VerifyOrExit(response != nullptr);

    SuccessOrExit(Tlv::Append<VersionTlv>(*response, mVersion));
    SuccessOrExit(Tlv::Append<HashTlv>(*response, GetHash()));
    SuccessOrExit(Tlv::Append<TotalTlv>(*response, static_cast<uint8_t>(total)));
    SuccessOrExit(Tlv::Append<OffsetTlv>(*response, offset));
    SuccessOrExit(Tlv::AppendTlv(*response, kGenerationsTlv, &mGroupKeyGens[1], kMaxGroupId));
    SuccessOrExit(Tlv::AppendTlvHeader(*response, kEntriesTlv, static_cast<uint16_t>(numEntries * sizeof(Entry))));

    for (const Entry &entry : mEntries)
    {
        if (!entry.IsInUse())
        {
            continue;
        }

        if (index++ < offset)
        {
            continue;
        }

        if (numSent >= numEntries)
        {
            break;
        }

        SuccessOrExit(response->Append(entry));
        numSent++;
    }

    SuccessOrExit(Get<Tmf::Agent>().SendMessage(*response, aMsg.mMessageInfo));
    response = nullptr;

exit:
    FreeMessage(response);
}

template <> void Registry::HandleTmf<kUriMultiPanRegistrySet>(Coap::Msg &aMsg)
{
    Status         status        = kStatusAccept;
    Coap::Message *response      = nullptr;
    bool           canReply      = false;
    bool           hasOnboarding = false;
    OffsetRange    changesRange;
    uint16_t       numChanges;
    uint16_t       sessionId;
    uint16_t       activeSessionId;
    uint32_t       expectedVersion;
    Snapshot       before;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());
    VerifyOrExit(aMsg.IsConfirmable());
    VerifyOrExit(!aMsg.mMessageInfo.IsHostInterface());

    canReply = true;

    // Right after becoming Leader, newer copies held by routers must
    // arrive first.
    if (mInSyncWindow || mFetchInFlight)
    {
        ExitNow(status = kStatusRejectBusy);
    }

    // Only the active commissioner may write, and only on top of the
    // current version.
    if ((Tlv::Find<MeshCoP::CommissionerSessionIdTlv>(aMsg.mMessage, sessionId) != kErrorNone) ||
        (Get<NetworkData::Leader>().FindCommissioningSessionId(activeSessionId) != kErrorNone) ||
        (sessionId != activeSessionId))
    {
        ExitNow(status = kStatusRejectSession);
    }

    if ((Tlv::Find<VersionTlv>(aMsg.mMessage, expectedVersion) != kErrorNone) || (expectedVersion != mVersion))
    {
        ExitNow(status = kStatusRejectStale);
    }

    if ((Tlv::FindTlvValueOffsetRange(aMsg.mMessage, kChangesTlv, changesRange) != kErrorNone) ||
        (changesRange.GetLength() % sizeof(Change) != 0))
    {
        ExitNow(status = kStatusRejectInvalid);
    }

    numChanges = static_cast<uint16_t>(changesRange.GetLength() / sizeof(Change));

    if ((numChanges == 0) || (numChanges > kMaxPendingChanges))
    {
        ExitNow(status = kStatusRejectInvalid);
    }

    // The commissioner on the Leader itself applied its changes to this
    // very copy already (`SubmitChange()`): applying them again would
    // undo what happened since (an onboarding slot reopened, a binding
    // made meanwhile cleared).
    if (!Get<ThreadNetif>().HasUnicastAddress(aMsg.mMessageInfo.GetPeerAddr()))
    {
        TakeSnapshot(before);

        for (uint16_t i = 0; i < numChanges; i++)
        {
            Change change;

            if ((aMsg.mMessage.Read(static_cast<uint16_t>(changesRange.GetOffset() + i * sizeof(Change)), change) !=
                 kErrorNone) ||
                (ApplyChange(change, /* aAtLeader */ true) != kErrorNone))
            {
                RestoreSnapshot(before);
                LogWarn("Registry write rejected: change %u can't be applied", i);
                ExitNow(status = kStatusRejectInvalid);
            }
        }
    }

    // The onboarding slots start now.
    for (uint16_t i = 0; i < numChanges; i++)
    {
        Change change;

        IgnoreError(aMsg.mMessage.Read(static_cast<uint16_t>(changesRange.GetOffset() + i * sizeof(Change)), change));

        if (change.mOp == kOpOnboarding)
        {
            Entry *entry = FindEntryForUpdate(change.mEui64);

            hasOnboarding = true;

            if (entry != nullptr)
            {
                mSlotOpenTime[entry - mEntries] = TimerMilli::GetNow();
            }
        }
    }

    if (hasOnboarding)
    {
        // Devices that attached before their slot was opened.
        IgnoreReturnValue(MatchBufferedReports());
    }

    CommitLeaderChange();
    LogInfo("Registry version %lu (%u change(s))", ToUlong(mVersion), numChanges);

exit:
    if (canReply)
    {
        response = Get<Tmf::Agent>().AllocateAndInitPriorityResponseFor(aMsg.mMessage);

        if ((response != nullptr) && (Tlv::Append<StatusTlv>(*response, status) == kErrorNone) &&
            (Tlv::Append<VersionTlv>(*response, mVersion) == kErrorNone) &&
            (Tlv::Append<HashTlv>(*response, GetHash()) == kErrorNone) &&
            (Get<Tmf::Agent>().SendMessage(*response, aMsg.mMessageInfo) == kErrorNone))
        {
            response = nullptr;
        }

        FreeMessage(response);
    }
}

template <> void Registry::HandleTmf<kUriMultiPanRegistryAttach>(Coap::Msg &aMsg)
{
    uint16_t        rloc16;
    Mac::PanId      panId;
    Mac::ExtAddress extAddress;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());
    VerifyOrExit(GetSenderRloc16(aMsg, rloc16) && Mle::IsRouterRloc16(rloc16));

    SuccessOrExit(Tlv::Find<PanIdTlv>(aMsg.mMessage, panId));
    SuccessOrExit(Tlv::Find<ExtAddressTlv>(aMsg.mMessage, extAddress));

    ProcessAttachReport(Get<KeyManager>().GetGroupIdForPan(panId), extAddress);

    if (aMsg.IsConfirmable())
    {
        IgnoreError(Get<Tmf::Agent>().SendAckResponse(aMsg));
    }

exit:
    return;
}

template <> void Registry::HandleTmf<kUriMultiPanRegistryNotify>(Coap::Msg &aMsg)
{
    // A router tells us its copy is newer than ours: fetch it from
    // that router (and only a router), and adopt it if it still is.

    uint16_t rloc16;
    uint32_t version;
    uint16_t hash;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());
    VerifyOrExit(GetSenderRloc16(aMsg, rloc16) && Mle::IsRouterRloc16(rloc16));
    VerifyOrExit(rloc16 != Get<Mle::Mle>().GetRloc16());

    SuccessOrExit(Tlv::Find<VersionTlv>(aMsg.mMessage, version));
    SuccessOrExit(Tlv::Find<HashTlv>(aMsg.mMessage, hash));

    if (aMsg.IsConfirmable())
    {
        IgnoreError(Get<Tmf::Agent>().SendAckResponse(aMsg));
    }

    VerifyOrExit(!mFetchInFlight);
    VerifyOrExit(mNumChangesInFlight == 0);

    // A router also notifies when only its key generations are newer
    // (same content otherwise): fetch whenever the copy differs. Routers
    // rate-limit their notifications.
    VerifyOrExit((version != mVersion) || (hash != GetHash()));

    LogInfo("Router 0x%04x has a different registry (version %lu, hash 0x%04x): fetching", rloc16, ToUlong(version),
            hash);
    StartFetch(/* aFromLeader */ false, rloc16, /* aHasExpected */ true, version, hash);

exit:
    return;
}

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
