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
 *   This file implements the Multi-PAN group registry.
 */

#include "multi_pan_registry.hpp"

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#include "instance/instance.hpp"

namespace ot {
namespace MultiPan {

RegisterLogModule("MultiPanReg");

Registry::Registry(Instance &aInstance)
    : InstanceLocator(aInstance)
    , mVersion(0)
{
    for (Entry &entry : mEntries)
    {
        entry.Clear();
    }

    ClearAllBytes(mGroupKeyGens);
}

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

Error Registry::SetMember(const Mac::ExtAddress &aEui64, uint8_t aGroupId, bool aSolo)
{
    Error   error = kErrorNone;
    Entry  *entry;
    uint8_t previousGroupId = kUnboundGroupId;

    VerifyOrExit((aGroupId != kUnboundGroupId) && (aGroupId <= kMaxGroupId), error = kErrorInvalidArgs);

    entry = FindEntry(aEui64);

    if (entry != nullptr)
    {
        VerifyOrExit((entry->GetGroupId() != aGroupId) || (entry->IsSolo() != aSolo));
        previousGroupId = entry->GetGroupId();
    }
    else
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

    entry->Set(aEui64, aGroupId, aSolo);
    LogInfo("%s -> group %u%s", aEui64.ToString().AsCString(), aGroupId, aSolo ? " (solo)" : "");

    if ((previousGroupId != kUnboundGroupId) && (previousGroupId != aGroupId))
    {
        ReleaseGroupIfUnused(previousGroupId);
    }

    HandleChanged();

exit:
    return error;
}

Error Registry::RemoveMember(const Mac::ExtAddress &aEui64)
{
    Error   error = kErrorNone;
    Entry  *entry = FindEntry(aEui64);
    uint8_t groupId;

    VerifyOrExit(entry != nullptr, error = kErrorNotFound);

    groupId = entry->GetGroupId();
    entry->Clear();
    LogInfo("%s removed (was group %u)", aEui64.ToString().AsCString(), groupId);

    ReleaseGroupIfUnused(groupId);
    HandleChanged();

exit:
    return error;
}

Error Registry::RemoveGroup(uint8_t aGroupId)
{
    Error error = kErrorNone;

    VerifyOrExit(IsGroupInUse(aGroupId), error = kErrorNotFound);

    for (Entry &entry : mEntries)
    {
        if (entry.GetGroupId() == aGroupId)
        {
            entry.Clear();
        }
    }

    LogInfo("Group %u removed", aGroupId);

    ReleaseGroupIfUnused(aGroupId);
    HandleChanged();

exit:
    return error;
}

Error Registry::BumpGroupKeyGeneration(uint8_t aGroupId)
{
    Error error = kErrorNone;

    VerifyOrExit(IsGroupInUse(aGroupId), error = kErrorNotFound);

    mGroupKeyGens[aGroupId]++;
    LogInfo("Group %u rekeyed (key generation %u)", aGroupId, mGroupKeyGens[aGroupId]);

    HandleChanged();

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

void Registry::HandleChanged(void)
{
    mVersion++;
    ApplyKeyGenerations();
}

void Registry::ApplyKeyGenerations(void)
{
    static_assert(kMaxGroupId == KeyManager::kMaxPans, "Group IDs must match the PAN key slots");

    Get<KeyManager>().SetGroupKeyGenerations(mGroupKeyGens);
}

} // namespace MultiPan
} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
