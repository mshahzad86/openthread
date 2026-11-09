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
    , mFetchInFlight(false)
    , mFetchNeeded(false)
    , mMergeAfterFetch(false)
    , mIsPublished(false)
    , mPublishedVersion(0)
    , mPublishedHash(0)
    , mPartitionId(0)
    , mTimer(aInstance)
{
    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    ClearAllBytes(mGroupKeyGens);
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

Registry::Entry *Registry::FindEntry(const Mac::ExtAddress &aEui64)
{
    return AsNonConst(AsConst(this)->FindEntry(aEui64));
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
        if (entry.GetGroupId() == aGroupId)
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
    bool isSolo = false;

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse() && (entry.GetGroupId() == aGroupId) && entry.IsSolo() && (entry.GetEui64() != aExcept))
        {
            isSolo = true;
            break;
        }
    }

    return isSolo;
}

uint8_t Registry::GetGroupKeyGeneration(uint8_t aGroupId) const
{
    return (aGroupId <= kMaxGroupId) ? mGroupKeyGens[aGroupId] : 0;
}

uint16_t Registry::GetHash(void) const
{
    // FNV-1a over the entries in use (in order) and the key
    // generations, folded to 16 bits. Every copy fetched from the
    // Leader keeps the Leader's order, so equal content hashes equal.

    uint32_t hash = 2166136261u;

    for (const Entry &entry : mEntries)
    {
        const uint8_t *bytes = reinterpret_cast<const uint8_t *>(&entry);

        if (!entry.IsInUse())
        {
            continue;
        }

        for (uint16_t i = 0; i < sizeof(Entry); i++)
        {
            hash = (hash ^ bytes[i]) * 16777619u;
        }
    }

    for (uint8_t gen : mGroupKeyGens)
    {
        hash = (hash ^ gen) * 16777619u;
    }

    return static_cast<uint16_t>((hash >> 16) ^ (hash & 0xffff));
}

//---------------------------------------------------------------------------------------------------------------------
// Changes

Error Registry::ApplyChange(const Change &aChange, bool aAtLeader)
{
    // Applies a change to this copy. At the Leader, a change that is
    // already applied (e.g. the commissioner is the Leader and applied
    // it first) is accepted as a no-op.

    Error   error   = kErrorNone;
    uint8_t groupId = aChange.mGroupId;
    Entry  *entry;

    switch (aChange.mOp)
    {
    case kOpSet:
    case kOpSetSolo:
    case kOpMerge:
    case kOpMergeSolo:
    {
        bool    solo    = (aChange.mOp == kOpSetSolo) || (aChange.mOp == kOpMergeSolo);
        bool    isMerge = (aChange.mOp == kOpMerge) || (aChange.mOp == kOpMergeSolo);
        uint8_t previousGroupId;

        VerifyOrExit((groupId != kUnboundGroupId) && (groupId <= kMaxGroupId), error = kErrorInvalidArgs);

        entry = FindEntry(aChange.mEui64);

        if (isMerge)
        {
            // Union of two partitions' registries: the Leader's entry
            // wins every conflict.
            if (entry != nullptr)
            {
                if ((entry->GetGroupId() != groupId) || (entry->IsSolo() != solo))
                {
                    LogNote("Merge conflict for %s: keeping group %u (not %u)",
                            aChange.mEui64.ToString().AsCString(), entry->GetGroupId(), groupId);
                }

                ExitNow();
            }

            if (solo ? IsGroupInUse(groupId) : IsSoloGroupOfAnother(groupId, aChange.mEui64))
            {
                LogNote("Merge conflict for %s: group %u is taken", aChange.mEui64.ToString().AsCString(), groupId);
                ExitNow();
            }
        }
        else
        {
            if ((entry != nullptr) && (entry->GetGroupId() == groupId) && (entry->IsSolo() == solo))
            {
                ExitNow();
            }

            if (solo)
            {
                // A solo group is its device's alone.
                for (const Entry &other : mEntries)
                {
                    VerifyOrExit(!other.IsInUse() || (other.GetGroupId() != groupId) ||
                                     (other.GetEui64() == aChange.mEui64),
                                 error = kErrorAlready);
                }
            }
            else
            {
                VerifyOrExit(!IsSoloGroupOfAnother(groupId, aChange.mEui64), error = kErrorAlready);
            }
        }

        if (entry == nullptr)
        {
            for (Entry &freeEntry : mEntries)
            {
                if (!freeEntry.IsInUse())
                {
                    entry = &freeEntry;
                    break;
                }
            }

            VerifyOrExit(entry != nullptr, error = kErrorNoBufs);
        }

        previousGroupId = entry->GetGroupId();
        entry->Set(aChange.mEui64, groupId, solo);
        LogInfo("%s -> group %u%s", aChange.mEui64.ToString().AsCString(), groupId, solo ? " (solo)" : "");

        if ((previousGroupId != kUnboundGroupId) && (previousGroupId != groupId))
        {
            ReleaseGroupIfUnused(previousGroupId);
        }

        break;
    }

    case kOpRemove:
        entry = FindEntry(aChange.mEui64);

        if (entry == nullptr)
        {
            error = aAtLeader ? kErrorNone : kErrorNotFound;
            ExitNow();
        }

        groupId = entry->GetGroupId();
        entry->Clear();
        LogInfo("%s removed (was group %u)", aChange.mEui64.ToString().AsCString(), groupId);
        ReleaseGroupIfUnused(groupId);
        break;

    case kOpRemoveGroup:
        if (!IsGroupInUse(groupId))
        {
            error = aAtLeader ? kErrorNone : kErrorNotFound;
            ExitNow();
        }

        for (Entry &member : mEntries)
        {
            if (member.GetGroupId() == groupId)
            {
                member.Clear();
            }
        }

        LogInfo("Group %u removed", groupId);
        ReleaseGroupIfUnused(groupId);
        break;

    case kOpSetKeyGen:
        VerifyOrExit((groupId != kUnboundGroupId) && (groupId <= kMaxGroupId), error = kErrorInvalidArgs);

        if (IsNewerGeneration(aChange.mValue, mGroupKeyGens[groupId]))
        {
            mGroupKeyGens[groupId] = aChange.mValue;
            LogInfo("Group %u: key generation %u", groupId, aChange.mValue);
        }

        break;

    default:
        error = kErrorInvalidArgs;
        break;
    }

exit:
    return error;
}

void Registry::ReleaseGroupIfUnused(uint8_t aGroupId)
{
    // A freed Group ID gets a new key generation, so the next devices
    // to use it never get a key an earlier device had.

    VerifyOrExit((aGroupId != kUnboundGroupId) && (aGroupId <= kMaxGroupId));
    VerifyOrExit(!IsGroupInUse(aGroupId));

    mGroupKeyGens[aGroupId]++;
    LogInfo("Group %u is free (key generation %u)", aGroupId, mGroupKeyGens[aGroupId]);

exit:
    return;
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
    change.mValue   = 0;

    return SubmitChange(change);
}

Error Registry::RemoveMember(const Mac::ExtAddress &aEui64)
{
    Change change;

    change.mOp      = kOpRemove;
    change.mEui64   = aEui64;
    change.mGroupId = kUnboundGroupId;
    change.mValue   = 0;

    return SubmitChange(change);
}

Error Registry::RemoveGroup(uint8_t aGroupId)
{
    Change change;

    change.mOp = kOpRemoveGroup;
    change.mEui64.Clear();
    change.mGroupId = aGroupId;
    change.mValue   = 0;

    return SubmitChange(change);
}

Error Registry::BumpGroupKeyGeneration(uint8_t aGroupId)
{
    Error  error = kErrorNone;
    Change change;

    VerifyOrExit(IsGroupInUse(aGroupId), error = kErrorNotFound);

    change.mOp = kOpSetKeyGen;
    change.mEui64.Clear();
    change.mGroupId = aGroupId;
    change.mValue   = static_cast<uint8_t>(mGroupKeyGens[aGroupId] + 1);

    error = SubmitChange(change);

exit:
    return error;
}

void Registry::HandleContentChanged(void)
{
    ApplyKeyGenerations();
    Save();
}

void Registry::ApplyKeyGenerations(void)
{
    static_assert(kMaxGroupId == KeyManager::kMaxPans, "Group IDs must match the PAN key slots");

    Get<KeyManager>().SetGroupKeyGenerations(mGroupKeyGens);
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

//---------------------------------------------------------------------------------------------------------------------
// Settings

void Registry::Save(void) const
{
    uint8_t  buffer[sizeof(uint32_t) + kMaxGroupId + 1 + kMaxEntries * sizeof(Entry)];
    uint16_t length = 0;

    LittleEndian::WriteUint32(mVersion, &buffer[length]);
    length += sizeof(uint32_t);

    memcpy(&buffer[length], mGroupKeyGens, sizeof(mGroupKeyGens));
    length += sizeof(mGroupKeyGens);

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse())
        {
            memcpy(&buffer[length], &entry, sizeof(Entry));
            length += sizeof(Entry);
        }
    }

    if (Get<SettingsDriver>().Set(kSettingsKey, buffer, length) != kErrorNone)
    {
        LogWarn("Failed to save the registry");
    }
}

void Registry::Restore(void)
{
    uint8_t  buffer[sizeof(uint32_t) + kMaxGroupId + 1 + kMaxEntries * sizeof(Entry)];
    uint16_t length = sizeof(buffer);
    uint16_t offset;
    uint8_t  index = 0;

    SuccessOrExit(Get<SettingsDriver>().Get(kSettingsKey, buffer, &length));
    VerifyOrExit(length >= sizeof(uint32_t) + sizeof(mGroupKeyGens));
    length = Min<uint16_t>(length, sizeof(buffer));

    mVersion = LittleEndian::ReadUint32(buffer);
    memcpy(mGroupKeyGens, &buffer[sizeof(uint32_t)], sizeof(mGroupKeyGens));

    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    for (offset = sizeof(uint32_t) + sizeof(mGroupKeyGens); (offset + sizeof(Entry) <= length) && (index < kMaxEntries);
         offset += sizeof(Entry))
    {
        memcpy(&mEntries[index++], &buffer[offset], sizeof(Entry));
    }

    LogInfo("Restored registry version %lu, %u devices", ToUlong(mVersion), index);

    ApplyKeyGenerations();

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

    bool                       found = false;
    NetworkData::Iterator      iterator = NetworkData::kIteratorInit;
    NetworkData::ServiceConfig config;
    uint16_t                   leaderRloc16 = Get<Mle::Mle>().GetLeaderRloc16();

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
    uint32_t version;
    uint16_t hash;

    VerifyOrExit(!Get<Mle::Mle>().IsLeader());
    VerifyOrExit(FindAnnouncement(version, hash));

    if ((version != mVersion) || (hash != GetHash()) || mMergeAfterFetch)
    {
        mFetchNeeded = true;
        SendFetch();
    }

exit:
    return;
}

void Registry::HandleNotifierEvents(Events aEvents)
{
    uint32_t partitionId;

    VerifyOrExit(aEvents.ContainsAny(kEventThreadRoleChanged | kEventThreadNetdataChanged |
                                     kEventThreadPartitionIdChanged));

    if (!Get<Mle::Mle>().IsAttached())
    {
        ExitNow();
    }

    partitionId = Get<Mle::Mle>().GetLeaderData().GetPartitionId();

    if (partitionId != mPartitionId)
    {
        // Moved to another partition (not the first attach after a
        // boot): push the entries its Leader lacks once its copy is
        // fetched. A Leader's copy is authoritative as it is.
        mMergeAfterFetch = (mPartitionId != 0) && !Get<Mle::Mle>().IsLeader();
        mPartitionId     = partitionId;
    }

    UpdateAnnouncement();
    CheckAnnouncement();

exit:
    return;
}

//---------------------------------------------------------------------------------------------------------------------
// Messages

Error Registry::AppendContent(Coap::Message &aMessage) const
{
    Error    error;
    uint16_t numEntries = 0;

    SuccessOrExit(error = Tlv::Append<VersionTlv>(aMessage, mVersion));
    SuccessOrExit(error = Tlv::AppendTlv(aMessage, kGenerationsTlv, &mGroupKeyGens[1], kMaxGroupId));

    for (const Entry &entry : mEntries)
    {
        numEntries += entry.IsInUse() ? 1 : 0;
    }

    SuccessOrExit(error = Tlv::AppendTlvHeader(aMessage, kEntriesTlv, numEntries * sizeof(Entry)));

    for (const Entry &entry : mEntries)
    {
        if (entry.IsInUse())
        {
            SuccessOrExit(error = aMessage.Append(entry));
        }
    }

exit:
    return error;
}

Error Registry::ReadContent(const Coap::Message &aMessage, Snapshot &aSnapshot) const
{
    Error       error;
    OffsetRange offsetRange;
    uint8_t     index = 0;

    for (Entry &entry : aSnapshot.mEntries)
    {
        entry.Clear();
    }

    ClearAllBytes(aSnapshot.mGroupKeyGens);

    SuccessOrExit(error = Tlv::Find<VersionTlv>(aMessage, aSnapshot.mVersion));

    SuccessOrExit(error = Tlv::FindTlvValueOffsetRange(aMessage, kGenerationsTlv, offsetRange));
    VerifyOrExit(offsetRange.GetLength() >= kMaxGroupId, error = kErrorParse);
    SuccessOrExit(error = aMessage.Read(offsetRange.GetOffset(), &aSnapshot.mGroupKeyGens[1], kMaxGroupId));

    SuccessOrExit(error = Tlv::FindTlvValueOffsetRange(aMessage, kEntriesTlv, offsetRange));
    VerifyOrExit(offsetRange.GetLength() % sizeof(Entry) == 0, error = kErrorParse);
    VerifyOrExit(offsetRange.GetLength() / sizeof(Entry) <= kMaxEntries, error = kErrorNoBufs);

    for (uint16_t offset = offsetRange.GetOffset(); offset < offsetRange.GetEndOffset(); offset += sizeof(Entry))
    {
        Entry &entry = aSnapshot.mEntries[index++];

        SuccessOrExit(error = aMessage.Read(offset, entry));
        VerifyOrExit(entry.GetGroupId() <= kMaxGroupId, error = kErrorParse);
    }

exit:
    return error;
}

void Registry::SendFetch(void)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(!mFetchInFlight);
    VerifyOrExit(Get<Mle::Mle>().IsAttached() && !Get<Mle::Mle>().IsLeader());

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistryGet);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleFetchResponse, this));
    message = nullptr;

    mFetchInFlight = true;
    LogInfo("Fetching the registry from the Leader");

exit:
    FreeMessage(message);

    if (error != kErrorNone)
    {
        mTimer.Start(kRetryDelay);
    }
}

void Registry::HandleFetchResponse(Coap::Msg *aMsg, Error aResult)
{
    Error    error = aResult;
    Snapshot fetched;
    Change   merge[kMaxEntries];
    uint8_t  numMerge = 0;
    uint8_t  oldGens[kMaxGroupId + 1];

    mFetchInFlight = false;

    SuccessOrExit(error);
    VerifyOrExit(aMsg->GetCode() == Coap::kCodeChanged, error = kErrorFailed);
    SuccessOrExit(error = ReadContent(aMsg->mMessage, fetched));

    if (mMergeAfterFetch)
    {
        // Our partition changed: offer the new Leader every entry it
        // lacks (it keeps its own on a conflict).
        for (const Entry &entry : mEntries)
        {
            bool known = false;

            if (!entry.IsInUse())
            {
                continue;
            }

            for (const Entry &other : fetched.mEntries)
            {
                if (other.IsInUse() && (other.GetEui64() == entry.GetEui64()))
                {
                    known = true;
                    break;
                }
            }

            if (!known)
            {
                Change &change = merge[numMerge++];

                change.mOp      = entry.IsSolo() ? kOpMergeSolo : kOpMerge;
                change.mEui64   = entry.GetEui64();
                change.mGroupId = entry.GetGroupId();
                change.mValue   = 0;
            }
        }

        memcpy(oldGens, mGroupKeyGens, sizeof(oldGens));
        mMergeAfterFetch = false;
    }

    RestoreSnapshot(fetched);
    mFetchNeeded = false;

    // Changes of ours the Leader hasn't accepted yet stay applied here.
    for (uint8_t i = 0; i < mNumPendingChanges; i++)
    {
        IgnoreError(ApplyChange(mPendingChanges[i], /* aAtLeader */ false));
    }

    HandleContentChanged();
    LogInfo("Fetched registry version %lu", ToUlong(mVersion));

    if (numMerge > 0)
    {
        SendMerge(merge, numMerge, oldGens);
    }

    if ((mNumPendingChanges > 0) && (mNumChangesInFlight == 0))
    {
        SendWrite();
    }

exit:
    if (error != kErrorNone)
    {
        LogWarn("Registry fetch failed: %s", ErrorToString(error));
        mTimer.Start(kRetryDelay);
    }
}

void Registry::SendWrite(void)
{
#if OPENTHREAD_CONFIG_COMMISSIONER_ENABLE
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;
    uint8_t        numChanges;

    VerifyOrExit((mNumPendingChanges > 0) && (mNumChangesInFlight == 0));
    VerifyOrExit(Get<Mle::Mle>().IsAttached(), error = kErrorInvalidState);

    if (!Get<MeshCoP::Commissioner>().IsActive())
    {
        // Only the active commissioner may write: drop the changes and
        // resynchronize with the Leader.
        LogWarn("Commissioner not active: dropping %u registry change(s)", mNumPendingChanges);
        mNumPendingChanges = 0;
        mFetchNeeded       = true;
        SendFetch();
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
        memmove(mPendingChanges, &mPendingChanges[numSent], (mNumPendingChanges - numSent) * sizeof(Change));
        mNumPendingChanges -= numSent;

        if (Tlv::Find<VersionTlv>(aMsg->mMessage, version) == kErrorNone)
        {
            mVersion = version;
            Save();
        }

        LogInfo("Registry write accepted (version %lu)", ToUlong(mVersion));
        SendWrite();
        break;

    case kStatusRejectStale:
        // Someone else changed the registry: fetch it, then retry.
        LogNote("Registry write: stale version, fetching");
        mFetchNeeded = true;
        SendFetch();
        break;

    default:
        LogWarn("Registry write rejected (status %u): dropping %u change(s)", status, numSent);
        memmove(mPendingChanges, &mPendingChanges[numSent], (mNumPendingChanges - numSent) * sizeof(Change));
        mNumPendingChanges -= numSent;
        mFetchNeeded = true;
        SendFetch();
        break;
    }

exit:
    return;
}

void Registry::SendMerge(const Change *aChanges, uint8_t aNumChanges, const uint8_t *aGens)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    message = Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriMultiPanRegistrySet);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::AppendTlv(*message, kGenerationsTlv, &aGens[1], kMaxGroupId));
    SuccessOrExit(error = Tlv::AppendTlv(*message, kChangesTlv, aChanges, aNumChanges * sizeof(Change)));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleMergeResponse, this));
    message = nullptr;

    LogInfo("Offering %u registry entr%s to the new Leader", aNumChanges, (aNumChanges == 1) ? "y" : "ies");

exit:
    FreeMessage(message);

    if (error != kErrorNone)
    {
        LogWarn("Failed to send registry merge: %s", ErrorToString(error));
    }
}

void Registry::HandleMergeResponse(Coap::Msg *aMsg, Error aResult)
{
    // The Leader announces the merged registry; we fetch it then.
    OT_UNUSED_VARIABLE(aMsg);

    if (aResult != kErrorNone)
    {
        LogWarn("Registry merge failed: %s", ErrorToString(aResult));
    }
}

void Registry::HandleTimer(void)
{
    if (mFetchNeeded)
    {
        SendFetch();
    }
    else if (mNumPendingChanges > 0)
    {
        SendWrite();
    }
}

//---------------------------------------------------------------------------------------------------------------------
// Leader

template <> void Registry::HandleTmf<kUriMultiPanRegistryGet>(Coap::Msg &aMsg)
{
    Coap::Message *response = nullptr;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());

    response = Get<Tmf::Agent>().AllocateAndInitPriorityResponseFor(aMsg.mMessage);
    VerifyOrExit(response != nullptr);

    SuccessOrExit(AppendContent(*response));
    SuccessOrExit(Get<Tmf::Agent>().SendMessage(*response, aMsg.mMessageInfo));
    response = nullptr;

exit:
    FreeMessage(response);
}

template <> void Registry::HandleTmf<kUriMultiPanRegistrySet>(Coap::Msg &aMsg)
{
    Status         status = kStatusAccept;
    Coap::Message *response = nullptr;
    OffsetRange    changesRange;
    OffsetRange    gensRange;
    bool           mergeOnly = true;
    uint16_t       numChanges;
    Snapshot       before;

    VerifyOrExit(Get<Mle::Mle>().IsLeader());
    VerifyOrExit(aMsg.IsConfirmable());

    if ((Tlv::FindTlvValueOffsetRange(aMsg.mMessage, kChangesTlv, changesRange) != kErrorNone) ||
        (changesRange.GetLength() % sizeof(Change) != 0))
    {
        ExitNow(status = kStatusRejectInvalid);
    }

    numChanges = changesRange.GetLength() / sizeof(Change);

    for (uint16_t i = 0; i < numChanges; i++)
    {
        Change change;

        IgnoreError(aMsg.mMessage.Read(changesRange.GetOffset() + i * sizeof(Change), change));
        mergeOnly = mergeOnly && ((change.mOp == kOpMerge) || (change.mOp == kOpMergeSolo));
    }

    if (!mergeOnly)
    {
        // A write: only from the active commissioner, and only on top
        // of the current version.
        uint16_t sessionId;
        uint16_t activeSessionId;
        uint32_t expectedVersion;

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
    }

    TakeSnapshot(before);

    for (uint16_t i = 0; i < numChanges; i++)
    {
        Change change;

        IgnoreError(aMsg.mMessage.Read(changesRange.GetOffset() + i * sizeof(Change), change));

        if (ApplyChange(change, /* aAtLeader */ true) != kErrorNone)
        {
            RestoreSnapshot(before);
            ExitNow(status = kStatusRejectInvalid);
        }
    }

    if (mergeOnly && (Tlv::FindTlvValueOffsetRange(aMsg.mMessage, kGenerationsTlv, gensRange) == kErrorNone) &&
        (gensRange.GetLength() >= kMaxGroupId))
    {
        // Key generations of the merged partition: a Group ID the
        // Leader didn't use takes the merged one (its devices hold that
        // key if they were merged in, else the newer one is kept). A
        // Group ID the Leader uses keeps the Leader's.
        uint8_t mergedGens[kMaxGroupId + 1];

        mergedGens[0] = 0;
        IgnoreError(aMsg.mMessage.Read(gensRange.GetOffset(), &mergedGens[1], kMaxGroupId));

        for (uint8_t groupId = 1; groupId <= kMaxGroupId; groupId++)
        {
            bool usedBefore = false;

            for (const Entry &entry : before.mEntries)
            {
                if (entry.GetGroupId() == groupId)
                {
                    usedBefore = true;
                    break;
                }
            }

            if (usedBefore)
            {
                continue;
            }

            if (IsGroupInUse(groupId) || IsNewerGeneration(mergedGens[groupId], mGroupKeyGens[groupId]))
            {
                mGroupKeyGens[groupId] = mergedGens[groupId];
            }
        }
    }

    mVersion++;
    HandleContentChanged();
    UpdateAnnouncement();
    LogInfo("Registry version %lu (%u change(s)%s)", ToUlong(mVersion), numChanges, mergeOnly ? ", merge" : "");

exit:
    if (Get<Mle::Mle>().IsLeader() && aMsg.IsConfirmable())
    {
        response = Get<Tmf::Agent>().AllocateAndInitPriorityResponseFor(aMsg.mMessage);

        if ((response != nullptr) && (Tlv::Append<StatusTlv>(*response, status) == kErrorNone) &&
            (Tlv::Append<VersionTlv>(*response, mVersion) == kErrorNone) &&
            (Get<Tmf::Agent>().SendMessage(*response, aMsg.mMessageInfo) == kErrorNone))
        {
            response = nullptr;
        }

        FreeMessage(response);
    }
}

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
