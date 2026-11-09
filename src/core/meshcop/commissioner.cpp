/*
 *  Copyright (c) 2016, The OpenThread Authors.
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
 *   This file implements a Commissioner role.
 */

#include "commissioner.hpp"

#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_COMMISSIONER_ENABLE

#include "instance/instance.hpp"
#include "thread/device_assignment.hpp"

namespace ot {
namespace MeshCoP {

RegisterLogModule("Commissioner");

Commissioner::Commissioner(Instance &aInstance)
    : InstanceLocator(aInstance)
    , mActiveJoiner(nullptr)
    , mJoinerPort(0)
    , mJoinerRloc(0)
    , mSessionId(0)
    , mTransmitAttempts(0)
    , mState(kStateDisabled)
    , mJoinerExpirationTimer(aInstance)
    , mTimer(aInstance)
    , mJoinerSessionTimer(aInstance)
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    , mStandbyEnabled(true)
    , mStartedByStandby(false)
    , mStandbyTimer(aInstance)
#endif
{
    ClearAllBytes(mJoiners);
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    mAddSequenceCounter = 0;
    mActiveJoinerPanId  = kNoAssignedPanId;
    mSoloGroupFirst     = 1;
    mSoloGroupLast      = MultiPan::Registry::kMaxGroupId;
#endif

    mCommissionerAloc.InitAsThreadOriginMeshLocal();
    mCommissionerAloc.mPreferred = true;

    IgnoreError(SetId("OpenThread Commissioner"));

    mProvisioningUrl[0] = kNullChar;
}

void Commissioner::SetState(State aState)
{
    State oldState = mState;

    OT_UNUSED_VARIABLE(oldState);

    SuccessOrExit(Get<Notifier>().Update(mState, aState, kEventCommissionerStateChanged));

    LogInfo("State: %s -> %s", StateToString(oldState), StateToString(aState));

    mStateCallback.InvokeIfSet(MapEnum(mState));

exit:
    return;
}

void Commissioner::SignalJoinerEvent(JoinerEvent aEvent, const Joiner *aJoiner) const
{
    otJoinerInfo    joinerInfo;
    Mac::ExtAddress joinerId;
    bool            noJoinerId = false;

    VerifyOrExit(mJoinerCallback.IsSet() && (aJoiner != nullptr));

    aJoiner->CopyToJoinerInfo(joinerInfo);

    if (aJoiner->mType == Joiner::kTypeEui64)
    {
        ComputeJoinerId(aJoiner->mSharedId.mEui64, joinerId);
    }
    else if (aJoiner == mActiveJoiner)
    {
        joinerId.SetFromIid(mJoinerIid);
    }
    else
    {
        noJoinerId = true;
    }

    mJoinerCallback.Invoke(MapEnum(aEvent), &joinerInfo, noJoinerId ? nullptr : &joinerId);

exit:
    return;
}

void Commissioner::HandleSecureAgentConnectEvent(Dtls::Session::ConnectEvent aEvent, void *aContext)
{
    static_cast<Commissioner *>(aContext)->HandleSecureAgentConnectEvent(aEvent);
}

void Commissioner::HandleSecureAgentConnectEvent(Dtls::Session::ConnectEvent aEvent)
{
    bool isConnected = (aEvent == Dtls::Session::kConnected);
    if (!isConnected)
    {
        mJoinerSessionTimer.Stop();
    }

    SignalJoinerEvent(isConnected ? kJoinerEventConnected : kJoinerEventEnd, mActiveJoiner);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    if (!isConnected)
    {
        // The session is over (finished, failed or timed out). Nothing about the *next* joiner
        // may be decided from this one, so don't leave a stale pointer behind.
        mActiveJoiner = nullptr;
    }
#endif
}

Commissioner::Joiner *Commissioner::GetUnusedJoinerEntry(void)
{
    Joiner *rval = nullptr;

    for (Joiner &joiner : mJoiners)
    {
        if (joiner.mType == Joiner::kTypeUnused)
        {
            rval = &joiner;
            break;
        }
    }

    return rval;
}

Commissioner::Joiner *Commissioner::FindJoinerEntry(const Mac::ExtAddress *aEui64)
{
    Joiner *rval = nullptr;

    for (Joiner &joiner : mJoiners)
    {
        switch (joiner.mType)
        {
        case Joiner::kTypeUnused:
        case Joiner::kTypeDiscerner:
            break;

        case Joiner::kTypeAny:
            if (aEui64 == nullptr)
            {
                ExitNow(rval = &joiner);
            }
            break;

        case Joiner::kTypeEui64:
            if ((aEui64 != nullptr) && (joiner.mSharedId.mEui64 == *aEui64))
            {
                ExitNow(rval = &joiner);
            }
            break;
        }
    }

exit:
    return rval;
}

Commissioner::Joiner *Commissioner::FindJoinerEntry(const JoinerDiscerner &aDiscerner)
{
    Joiner *rval = nullptr;

    for (Joiner &joiner : mJoiners)
    {
        if ((joiner.mType == Joiner::kTypeDiscerner) && (aDiscerner == joiner.mSharedId.mDiscerner))
        {
            rval = &joiner;
            break;
        }
    }

    return rval;
}

Commissioner::Joiner *Commissioner::FindBestMatchingJoinerEntry(const Mac::ExtAddress &aReceivedJoinerId)
{
    Joiner         *best = nullptr;
    Mac::ExtAddress joinerId;

    // Prefer a full Joiner ID match, if not found use the entry
    // accepting any joiner.

    for (Joiner &joiner : mJoiners)
    {
        switch (joiner.mType)
        {
        case Joiner::kTypeUnused:
            break;

        case Joiner::kTypeAny:
            if (best == nullptr)
            {
                best = &joiner;
            }
            break;

        case Joiner::kTypeEui64:
            ComputeJoinerId(joiner.mSharedId.mEui64, joinerId);
            if (joinerId == aReceivedJoinerId)
            {
                ExitNow(best = &joiner);
            }
            break;

        case Joiner::kTypeDiscerner:
            if (joiner.mSharedId.mDiscerner.Matches(aReceivedJoinerId))
            {
                if ((best == nullptr) ||
                    ((best->mType == Joiner::kTypeDiscerner) &&
                     (best->mSharedId.mDiscerner.GetLength() < joiner.mSharedId.mDiscerner.GetLength())))
                {
                    best = &joiner;
                }
            }
            break;
        }
    }

exit:
    return best;
}

void Commissioner::RemoveJoinerEntry(Commissioner::Joiner &aJoiner)
{
    // Create a copy of `aJoiner` to use for signaling joiner event
    // and logging after the entry is removed. This ensures the joiner
    // event callback is invoked after all states are cleared.

    Joiner joinerCopy = aJoiner;

    aJoiner.mType = Joiner::kTypeUnused;

    if (&aJoiner == mActiveJoiner)
    {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        LogMultiPan("mActiveJoiner cleared (joiner entry removed)");
#endif
        mActiveJoiner = nullptr;
    }

    SendCommissionerSet();

    LogJoinerEntry("Removed", joinerCopy);
    SignalJoinerEvent(kJoinerEventRemoved, &joinerCopy);
}

Error Commissioner::Start(StateCallback aStateCallback, JoinerCallback aJoinerCallback, void *aCallbackContext)
{
    Error error = kErrorNone;

    VerifyOrExit(Get<Mle::Mle>().IsAttached(), error = kErrorInvalidState);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    if ((mState != kStateDisabled) && mStartedByStandby)
    {
        // Started on its own as a standby commissioner: the app takes
        // it over (its callbacks from now on).
        mStateCallback.Set(aStateCallback, aCallbackContext);
        mJoinerCallback.Set(aJoinerCallback, aCallbackContext);
        mStartedByStandby = false;
        mStandbyEnabled   = true;
        LogInfo("Standby commissioner taken over by the app");
        ExitNow();
    }

    mStandbyEnabled = true;
    mStandbyTimer.Stop();
#endif

    VerifyOrExit(mState == kStateDisabled, error = kErrorAlready);

    SuccessOrExit(error = Get<Tmf::SecureAgent>().Open(SendRelayTransmit, this));

    Get<Tmf::SecureAgent>().SetConnectCallback(HandleSecureAgentConnectEvent, this);

    mStateCallback.Set(aStateCallback, aCallbackContext);
    mJoinerCallback.Set(aJoinerCallback, aCallbackContext);
    mTransmitAttempts = 0;

    SuccessOrExit(error = SendPetition());
    SetState(kStatePetition);

    LogInfo("start commissioner %s", mCommissionerId);

exit:
    if ((error != kErrorNone) && (error != kErrorAlready))
    {
        Get<Tmf::SecureAgent>().Close();
        LogWarnOnError(error, "start commissioner");
    }

    return error;
}

Error Commissioner::Stop(ResignMode aResignMode)
{
    Error error      = kErrorNone;
    bool  needResign = false;

    VerifyOrExit(mState != kStateDisabled, error = kErrorAlready);

    mJoinerSessionTimer.Stop();
    Get<Tmf::SecureAgent>().Close();

    if (mState == kStateActive)
    {
        Get<ThreadNetif>().RemoveUnicastAddress(mCommissionerAloc);
        ClearJoiners();
        needResign = true;
    }
    else if (mState == kStatePetition)
    {
        mTransmitAttempts = 0;
    }

    mTimer.Stop();

    SetState(kStateDisabled);

    if (needResign && (aResignMode == kSendKeepAliveToResign))
    {
        SendKeepAlive();
    }

exit:
    if (error != kErrorAlready)
    {
        LogWarnOnError(error, "stop commissioner");
    }

    return error;
}

Error Commissioner::SetId(const char *aId)
{
    Error error = kErrorNone;

    VerifyOrExit(IsDisabled(), error = kErrorInvalidState);
    error = StringCopy(mCommissionerId, aId, kStringCheckUtf8Encoding);

exit:
    return error;
}

void Commissioner::ComputeBloomFilter(SteeringData &aSteeringData) const
{
    Mac::ExtAddress joinerId;

    IgnoreError(aSteeringData.Init(SteeringData::kMaxLength));

    for (const Joiner &joiner : mJoiners)
    {
        switch (joiner.mType)
        {
        case Joiner::kTypeUnused:
            break;

        case Joiner::kTypeEui64:
            ComputeJoinerId(joiner.mSharedId.mEui64, joinerId);
            IgnoreError(aSteeringData.UpdateBloomFilter(joinerId));
            break;

        case Joiner::kTypeDiscerner:
            IgnoreError(aSteeringData.UpdateBloomFilter(joiner.mSharedId.mDiscerner));
            break;

        case Joiner::kTypeAny:
            aSteeringData.SetToPermitAllJoiners();
            ExitNow();
        }
    }

exit:
    return;
}

void Commissioner::SendCommissionerSet(void)
{
    Error                error = kErrorNone;
    CommissioningDataset dataset;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);

    dataset.Clear();

    dataset.SetSessionId(mSessionId);
    ComputeBloomFilter(dataset.UpdateSteeringData());

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    {
        // The per-PAN Steering Data rides along as an extra TLV of the
        // Commissioner Dataset. The standard Steering Data is kept (the
        // union of all joiners): it tells infrastructure routers that
        // joining is open, and end devices never see the Commissioning
        // Data at all.
        uint8_t tlvs[kMultiPanSteeringTlvMaxSize];
        uint8_t length = BuildMultiPanSteeringTlv(tlvs);

        error = SendMgmtCommissionerSetRequest(dataset, (length > 0) ? tlvs : nullptr, length);
    }
#else
    error = SendMgmtCommissionerSetRequest(dataset, nullptr, 0);
#endif

exit:
    LogWarnOnError(error, "send MGMT_COMMISSIONER_SET.req");
    OT_UNUSED_VARIABLE(error);
}

void Commissioner::ClearJoiners(void)
{
    for (Joiner &joiner : mJoiners)
    {
        joiner.mType = Joiner::kTypeUnused;
    }

    SendCommissionerSet();
}

Error Commissioner::AddJoiner(const Mac::ExtAddress *aEui64,
                              const JoinerDiscerner *aDiscerner,
                              const char            *aPskd,
                              uint32_t               aTimeout)
{
    Error   error = kErrorNone;
    Joiner *joiner;
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    bool isNewEntry;
#endif

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);

    if (aDiscerner != nullptr)
    {
        VerifyOrExit(aDiscerner->IsValid(), error = kErrorInvalidArgs);
        joiner = FindJoinerEntry(*aDiscerner);
    }
    else
    {
        joiner = FindJoinerEntry(aEui64);
    }

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    isNewEntry = (joiner == nullptr);
#endif

    if (joiner == nullptr)
    {
        joiner = GetUnusedJoinerEntry();
    }

    VerifyOrExit(joiner != nullptr, error = kErrorNoBufs);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    if (isNewEntry)
    {
        // A reused slot may still carry a previous occupant's group assignment;
        // a brand-new entry always starts ungrouped.
        joiner->mGroupId = kUnboundGroupId;
        joiner->mLastChildExtAddress.Clear();
    }

    // Every (re-)add makes this entry the one the Joiner Router expects next, and puts it back
    // in the not-yet-finalized state (e.g. when an already-onboarded device is onboarded again).
    joiner->mAddSequence = ++mAddSequenceCounter;
    joiner->mFinalized   = false;
#endif

    SuccessOrExit(error = joiner->mPskd.SetFrom(aPskd));

    if (aDiscerner != nullptr)
    {
        joiner->mType                = Joiner::kTypeDiscerner;
        joiner->mSharedId.mDiscerner = *aDiscerner;
    }
    else if (aEui64 != nullptr)
    {
        joiner->mType            = Joiner::kTypeEui64;
        joiner->mSharedId.mEui64 = *aEui64;
    }
    else
    {
        joiner->mType = Joiner::kTypeAny;
    }

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    if (aEui64 != nullptr)
    {
        // Group lookup and PAN decision: a wildcard `*` or `JoinerDiscerner` entry has
        // no single EUI-64 to look up, so it's left ungrouped.
        error = ResolveJoinerPanId(*joiner, *aEui64);

        if (error != kErrorNone)
        {
            if (isNewEntry)
            {
                // Don't leave a half-configured entry behind.
                joiner->mType = Joiner::kTypeUnused;
            }

            ExitNow();
        }
    }
    else
    {
        joiner->mGroupId = kUnboundGroupId;
    }
#endif

    joiner->mExpirationTime = TimerMilli::GetNow() + Time::SecToMsec(aTimeout);

    mJoinerExpirationTimer.FireAtIfEarlier(joiner->mExpirationTime);

    SendCommissionerSet();

    LogJoinerEntry("Added", *joiner);

exit:
    return error;
}

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE

uint16_t Commissioner::GetAssignedPanId(const Joiner &aJoiner) const
{
    Mac::PanId panId = kNoAssignedPanId;

    if ((aJoiner.mGroupId == kUnboundGroupId) ||
        (Get<KeyManager>().GetPanIdForGroup(aJoiner.mGroupId, panId) != kErrorNone))
    {
        panId = kNoAssignedPanId;
    }

    return panId;
}

Error Commissioner::AllocateSoloGroupId(uint8_t &aGroupId) const
{
    // A solo device is a group of one. Its Group ID comes from this
    // commissioner's own block, so two commissioners (e.g. one per
    // partition) never give the same Group ID to different devices.

    Error   error = kErrorNoBufs;
    uint8_t last  = Min(mSoloGroupLast, Get<KeyManager>().GetMaxGroupId());

    for (uint16_t groupId = mSoloGroupFirst; groupId <= last; groupId++)
    {
        Mac::PanId panId;
        bool       inUse = false;

        if (Get<MultiPan::Registry>().IsGroupInUse(static_cast<uint8_t>(groupId)) ||
            (Get<KeyManager>().GetPanIdForGroup(static_cast<uint8_t>(groupId), panId) != kErrorNone))
        {
            continue;
        }

        // A device without an EUI-64 (wildcard joiner) is on a PAN
        // without being in the registry: skip PANs with children here.
        for (Child &child : Get<ChildTable>().Iterate(Child::kInStateValidOrRestoring))
        {
            if (child.GetPanId() == panId)
            {
                inUse = true;
                break;
            }
        }

        if (!inUse && !IsPanReserved(panId))
        {
            aGroupId = static_cast<uint8_t>(groupId);
            error    = kErrorNone;
            break;
        }
    }

    if (error != kErrorNone)
    {
        // Fail closed: an end device never falls back to PAN0.
        LogWarn("No free solo Group ID in block %u-%u", mSoloGroupFirst, last);
    }

    return error;
}

Error Commissioner::ResolveJoinerPanId(Joiner &aJoiner, const Mac::ExtAddress &aEui64)
{
    // Every EUI-64 Joiner entry ends up with a group, and so a concrete
    // PAN, here: the Joiner Router has to advertise it in the Discovery
    // Response before the joiner can be identified, and the joiner
    // keeps whatever PAN it was told.

    Error               error         = kErrorNone;
    MultiPan::Registry &registry      = Get<MultiPan::Registry>();
    uint16_t            previousPanId = GetAssignedPanId(aJoiner);
    uint8_t             groupId       = registry.FindGroupId(aEui64);
    Mac::PanId          newPanId;

    if (groupId == kUnboundGroupId)
    {
        // Not in the registry: a solo device. Its group is written to
        // the registry before its PAN is ever advertised.
        SuccessOrExit(error = AllocateSoloGroupId(groupId));
        SuccessOrExit(error = registry.SetMember(aEui64, groupId, /* aSolo */ true));
    }

    if (Get<KeyManager>().GetPanIdForGroup(groupId, newPanId) != kErrorNone)
    {
        LogWarn("Group %u has no end-device PAN (PAN list too short?)", groupId);
        ExitNow(error = kErrorNoBufs);
    }

    aJoiner.mGroupId = groupId;

    LogMultiPan("ResolveJoinerPanId: groupId=%u prevPan=0x%04x newPan=0x%04x", groupId, previousPanId, newPanId);

    // A device that already had a *different* PAN gets force-detached
    // so it reattaches under the new one.
    if ((previousPanId != kNoAssignedPanId) && (newPanId != previousPanId))
    {
        ForceDetachIfAttached(aJoiner);
    }

exit:
    return error;
}

uint8_t Commissioner::BuildMultiPanSteeringTlv(uint8_t *aTlv) const
{
    // Each joiner learns its own PAN while searching: for each PAN with
    // pending EUI-64 joiners, a bloom filter of only those joiners'
    // Joiner IDs. A stock joiner keeps only a Discovery Response whose
    // Steering Data has its Joiner ID, i.e. the one for its PAN. At most
    // `kMaxSteeringPans` PANs at once, oldest first; the rest wait.

    Mac::PanId pans[kMaxSteeringPans];
    uint32_t   firstSeqs[kMaxSteeringPans];
    uint8_t    numPans = 0;
    uint8_t    flags   = 0;
    uint8_t    length  = 0;
    uint8_t   *value   = &aTlv[sizeof(Tlv)];

    for (const Joiner &joiner : mJoiners)
    {
        Mac::PanId panId;
        uint8_t    index;

        if ((joiner.mType == Joiner::kTypeUnused) || joiner.mFinalized)
        {
            continue;
        }

        panId = (joiner.mType == Joiner::kTypeEui64) ? GetAssignedPanId(joiner) : kNoAssignedPanId;

        if (panId == kNoAssignedPanId)
        {
            // Wildcard / discerner joiner: one round-robin response.
            flags |= MultiPanSteeringTlv::kFlagOtherJoiners;
            continue;
        }

        for (index = 0; index < numPans; index++)
        {
            if (pans[index] == panId)
            {
                firstSeqs[index] = Min(firstSeqs[index], joiner.mAddSequence);
                break;
            }
        }

        if (index < numPans)
        {
            continue;
        }

        if (numPans < kMaxSteeringPans)
        {
            index = numPans++;
        }
        else
        {
            // Full: replace the most recently added PAN if this one is older.
            index = 0;

            for (uint8_t i = 1; i < numPans; i++)
            {
                if (firstSeqs[i] > firstSeqs[index])
                {
                    index = i;
                }
            }

            if (firstSeqs[index] < joiner.mAddSequence)
            {
                continue;
            }
        }

        pans[index]      = panId;
        firstSeqs[index] = joiner.mAddSequence;
    }

    VerifyOrExit((numPans > 0) || (flags != 0));

    value[length++] = flags;

    for (uint8_t i = 0; i < numPans; i++)
    {
        SteeringData steeringData;

        IgnoreError(steeringData.Init(kSteeringDataLength));

        for (const Joiner &joiner : mJoiners)
        {
            Mac::ExtAddress joinerId;

            if ((joiner.mType != Joiner::kTypeEui64) || joiner.mFinalized || (GetAssignedPanId(joiner) != pans[i]))
            {
                continue;
            }

            ComputeJoinerId(joiner.mSharedId.mEui64, joinerId);
            IgnoreError(steeringData.UpdateBloomFilter(joinerId));
        }

        BigEndian::WriteUint16(pans[i], &value[length]);
        length += sizeof(uint16_t);
        value[length++] = steeringData.GetLength();
        memcpy(&value[length], steeringData.GetData(), steeringData.GetLength());
        length += steeringData.GetLength();

        LogMultiPan("Per-PAN steering data: PAN 0x%04x", pans[i]);
    }

    aTlv[0] = MultiPanSteeringTlv::kType;
    aTlv[1] = length;
    length += sizeof(Tlv);

exit:
    return length;
}

bool Commissioner::IsPanReserved(uint16_t aPanId) const
{
    bool reserved = false;

    for (const Joiner &joiner : mJoiners)
    {
        if ((joiner.mType != Joiner::kTypeUnused) && (GetAssignedPanId(joiner) == aPanId))
        {
            reserved = true;
            break;
        }
    }

    return reserved;
}

void Commissioner::RecordFinalizedJoinerChildAddress(const Mac::ExtAddress &aExtAddress, uint16_t aPanId)
{
    Joiner         *target = nullptr;
    Mac::ExtAddress noChildAddress;

    noChildAddress.Clear();

    for (Joiner &joiner : mJoiners)
    {
        if ((joiner.mType == Joiner::kTypeUnused) || !joiner.mFinalized || (GetAssignedPanId(joiner) != aPanId) ||
            (joiner.mLastChildExtAddress != noChildAddress))
        {
            continue;
        }

        if ((target == nullptr) || (joiner.mAddSequence > target->mAddSequence))
        {
            target = &joiner;
        }
    }

    if (target != nullptr)
    {
        target->mLastChildExtAddress = aExtAddress;
    }
}

void Commissioner::ForceDetachIfAttached(Joiner &aJoiner)
{
    Mac::ExtAddress noChildAddress;

    noChildAddress.Clear();

    if (aJoiner.mLastChildExtAddress != noChildAddress)
    {
        Child *child = Get<ChildTable>().FindChild(aJoiner.mLastChildExtAddress, Child::kInStateValid);

        if (child != nullptr)
        {
            Get<Mle::Mle>().RemoveNeighbor(*child);
            LogInfo("Force-detached previously joined child following a group PAN change");
        }
        // If not found, the device isn't currently attached - nothing to evict. It will
        // pick up its new group PAN the next time it does attach.
    }

    aJoiner.mLastChildExtAddress.Clear();
}

Error Commissioner::CheckJoinerPanId(Joiner                &aJoiner,
                                     const Mac::ExtAddress &aJoinerId,
                                     uint16_t               aJoinerRloc,
                                     const Coap::Message   &aRelayRx)
{
    // Determines the PAN the joiner's frames actually arrive on (C2),
    // and only accepts the session if it is the joiner's assigned PAN.
    // Without a Multi-PAN list there is nothing to check (stock).

    Error      error = kErrorNone;
    Mac::PanId actualPanId;
    bool       found;

    mActiveJoinerPanId = kNoAssignedPanId;

    VerifyOrExit(Get<KeyManager>().GetPanIdCount() > 0);

    if (Tlv::Find<MultiPanJoinerPanIdTlv>(aRelayRx, actualPanId) == kErrorNone)
    {
        // The Joiner Router (this node or another) reports the PAN.
        found = true;
    }
    else if (aJoinerRloc == Get<Mle::Mle>().GetRloc16())
    {
        // This node is the Joiner Router: its MAC saw the frames.
        found = Get<Mac::Mac>().FindPeerPanId(aJoinerId, actualPanId);
    }
    else
    {
        found = false;
    }

    if (!found || !Get<KeyManager>().IsEndDevicePan(actualPanId))
    {
        LogWarn("Joiner's PAN is unknown or not an end-device PAN; dropping session");
        ExitNow(error = kErrorSecurity);
    }

    if ((GetAssignedPanId(aJoiner) != kNoAssignedPanId) && (actualPanId != GetAssignedPanId(aJoiner)))
    {
        // Drop this attempt. Making this joiner the expected one means its retry will be
        // advertised the right PAN.
        aJoiner.mAddSequence = ++mAddSequenceCounter;
        LogMultiPan("PAN mismatch: joiner is assigned 0x%04x but is on 0x%04x; dropping session",
                    GetAssignedPanId(aJoiner), actualPanId);
        ExitNow(error = kErrorSecurity);
    }

    mActiveJoinerPanId = actualPanId;
    LogMultiPan("Joiner session on PAN 0x%04x (assigned 0x%04x)", actualPanId, GetAssignedPanId(aJoiner));

exit:
    return error;
}

Error Commissioner::AddGroupMember(const Mac::ExtAddress &aEui64, uint8_t aGroupId)
{
    Error               error    = kErrorNone;
    MultiPan::Registry &registry = Get<MultiPan::Registry>();
    Joiner             *joiner;

    // Registry changes are written to the Leader with this
    // commissioner's session: only an active commissioner can make them.
    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);
    VerifyOrExit((aGroupId != kUnboundGroupId) && (aGroupId <= Get<KeyManager>().GetMaxGroupId()),
                 error = kErrorInvalidArgs);

    // A solo device's Group ID is its alone.
    VerifyOrExit(!registry.IsSoloGroupOfAnother(aGroupId, aEui64), error = kErrorAlready);

    SuccessOrExit(error = registry.SetMember(aEui64, aGroupId, /* aSolo */ false));

    // A device that already has a Joiner entry moves to the group's PAN
    // (force-detached if its PAN changes).
    joiner = FindJoinerEntry(&aEui64);

    if (joiner != nullptr)
    {
        IgnoreError(ResolveJoinerPanId(*joiner, aEui64));
    }


    SendCommissionerSet();
exit:
    return error;
}

Error Commissioner::RemoveGroupMember(const Mac::ExtAddress &aEui64)
{
    Error   error = kErrorNone;
    Joiner *joiner;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);
    SuccessOrExit(error = Get<MultiPan::Registry>().RemoveMember(aEui64));

    // A device that has a Joiner entry becomes a solo device, the same
    // as an EUI-64 that was never grouped (force-detached if its PAN
    // changes).
    joiner = FindJoinerEntry(&aEui64);

    if (joiner != nullptr)
    {
        IgnoreError(ResolveJoinerPanId(*joiner, aEui64));
    }


    SendCommissionerSet();
exit:
    return error;
}

Error Commissioner::RekeyGroup(uint8_t aGroupId)
{
    Error      error = kErrorNone;
    Mac::PanId panId = kNoAssignedPanId;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);
    IgnoreError(Get<KeyManager>().GetPanIdForGroup(aGroupId, panId));

    // The group's PAN gets a new key on every node. Its members still
    // hold the old key: they can't stay attached, and must be
    // commissioned again (an over-the-air rekey, sent under the old
    // key, would not evict an attacker holding it anyway).
    SuccessOrExit(error = Get<MultiPan::Registry>().BumpGroupKeyGeneration(aGroupId));

    for (Joiner &joiner : mJoiners)
    {
        if ((joiner.mType != Joiner::kTypeUnused) && (joiner.mGroupId == aGroupId))
        {
            ForceDetachIfAttached(joiner);
        }
    }

    for (Child &child : Get<ChildTable>().Iterate(Child::kInStateAnyExceptInvalid))
    {
        if (child.GetPanId() == panId)
        {
            Get<Mle::Mle>().RemoveNeighbor(child);
        }
    }

    LogNote("Group %u rekeyed: its members must be commissioned again", aGroupId);

exit:
    return error;
}

Error Commissioner::DeleteGroup(uint8_t aGroupId)
{
    Error error = kErrorNone;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);
    SuccessOrExit(error = Get<MultiPan::Registry>().RemoveGroup(aGroupId));

    // Disband: every member with a Joiner entry falls back to its own
    // solo group, the same as an EUI-64 that was never grouped, and is
    // force-detached to pick it up.
    for (Joiner &joiner : mJoiners)
    {
        if ((joiner.mType == Joiner::kTypeUnused) || (joiner.mGroupId != aGroupId))
        {
            continue;
        }

        if (joiner.mType == Joiner::kTypeEui64)
        {
            IgnoreError(ResolveJoinerPanId(joiner, joiner.mSharedId.mEui64));
        }
        else
        {
            joiner.mGroupId = kUnboundGroupId;
            ForceDetachIfAttached(joiner);
        }
    }


    SendCommissionerSet();
exit:
    return error;
}

void Commissioner::SetStandbyEnabled(bool aEnabled)
{
    mStandbyEnabled = aEnabled;
    EvaluateStandby();
}

bool Commissioner::IsAnyCommissionerActive(void) const
{
    // An active commissioner's Commissioning Data has a Border Agent
    // Locator; after it resigns or times out, the Leader keeps only a
    // new Session ID.
    uint16_t rloc16;

    return Get<NetworkData::Leader>().FindBorderAgentRloc(rloc16) == kErrorNone;
}

void Commissioner::HandleNotifierEvents(Events aEvents)
{
    if (aEvents.ContainsAny(kEventThreadNetdataChanged | kEventThreadRoleChanged))
    {
        EvaluateStandby();
    }
}

void Commissioner::EvaluateStandby(void)
{
    // Only an infrastructure router (router or Leader on PAN0, with a
    // Multi-PAN list) is a standby commissioner.
    bool watch = mStandbyEnabled && (mState == kStateDisabled) && Get<Mle::Mle>().IsRouterOrLeader() &&
                 (Get<KeyManager>().GetPanIdCount() > 0) && !IsAnyCommissionerActive();

    if (!watch)
    {
        mStandbyTimer.Stop();
    }
    else if (!mStandbyTimer.IsRunning())
    {
        uint32_t delay = Time::SecToMsec(kKeepAliveTimeout) + Random::NonCrypto::GenerateUpToExcluding<uint32_t>(
                                                                   kStandbyMaxJitter + 1);

        mStandbyTimer.Start(delay);
        LogInfo("No active commissioner: standby petition in %lu ms unless one appears", ToUlong(delay));
    }
}

void Commissioner::HandleStandbyTimer(void)
{
    VerifyOrExit(mStandbyEnabled && (mState == kStateDisabled) && Get<Mle::Mle>().IsRouterOrLeader());
    VerifyOrExit(!IsAnyCommissionerActive());

    LogNote("No commissioner for %lu s: standby commissioner petitions", ToUlong(kKeepAliveTimeout));

    if (Start(nullptr, nullptr, nullptr) == kErrorNone)
    {
        mStartedByStandby = true;
    }

exit:
    // A rejected petition leaves us disabled: keep watching.
    EvaluateStandby();
}

Error Commissioner::SetSoloGroupBlock(uint8_t aFirst, uint8_t aLast)
{
    Error error = kErrorNone;

    VerifyOrExit((aFirst != kUnboundGroupId) && (aFirst <= aLast) && (aLast <= MultiPan::Registry::kMaxGroupId),
                 error = kErrorInvalidArgs);

    mSoloGroupFirst = aFirst;
    mSoloGroupLast  = aLast;

exit:
    return error;
}

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE

void Commissioner::Joiner::CopyToJoinerInfo(otJoinerInfo &aJoiner) const
{
    ClearAllBytes(aJoiner);

    switch (mType)
    {
    case kTypeAny:
        aJoiner.mType = OT_JOINER_INFO_TYPE_ANY;
        break;

    case kTypeEui64:
        aJoiner.mType            = OT_JOINER_INFO_TYPE_EUI64;
        aJoiner.mSharedId.mEui64 = mSharedId.mEui64;
        break;

    case kTypeDiscerner:
        aJoiner.mType                = OT_JOINER_INFO_TYPE_DISCERNER;
        aJoiner.mSharedId.mDiscerner = mSharedId.mDiscerner;
        break;

    case kTypeUnused:
        ExitNow();
    }

    aJoiner.mPskd           = mPskd;
    aJoiner.mExpirationTime = mExpirationTime - TimerMilli::GetNow();

exit:
    return;
}

Error Commissioner::GetNextJoinerInfo(uint16_t &aIterator, otJoinerInfo &aJoinerInfo) const
{
    Error error = kErrorNone;

    while (aIterator < GetArrayLength(mJoiners))
    {
        const Joiner &joiner = mJoiners[aIterator++];

        if (joiner.mType != Joiner::kTypeUnused)
        {
            joiner.CopyToJoinerInfo(aJoinerInfo);
            ExitNow();
        }
    }

    error = kErrorNotFound;

exit:
    return error;
}

Error Commissioner::RemoveJoiner(const Mac::ExtAddress *aEui64, const JoinerDiscerner *aDiscerner, uint32_t aDelay)
{
    Error   error = kErrorNone;
    Joiner *joiner;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);

    if (aDiscerner != nullptr)
    {
        VerifyOrExit(aDiscerner->IsValid(), error = kErrorInvalidArgs);
        joiner = FindJoinerEntry(*aDiscerner);
    }
    else
    {
        joiner = FindJoinerEntry(aEui64);
    }

    VerifyOrExit(joiner != nullptr, error = kErrorNotFound);

    RemoveJoiner(*joiner, aDelay);

exit:
    return error;
}

void Commissioner::RemoveJoiner(Joiner &aJoiner, uint32_t aDelay)
{
    if (aDelay > 0)
    {
        TimeMilli newExpirationTime = TimerMilli::GetNow() + Time::SecToMsec(aDelay);

        if (aJoiner.mExpirationTime > newExpirationTime)
        {
            aJoiner.mExpirationTime = newExpirationTime;
            mJoinerExpirationTimer.FireAtIfEarlier(newExpirationTime);
        }
    }
    else
    {
        RemoveJoinerEntry(aJoiner);
    }
}

Error Commissioner::SetProvisioningUrl(const char *aProvisioningUrl)
{
    return StringCopy(mProvisioningUrl, aProvisioningUrl, kStringCheckUtf8Encoding);
}

void Commissioner::HandleTimer(void)
{
    switch (mState)
    {
    case kStateDisabled:
        break;

    case kStatePetition:
        IgnoreError(SendPetition());
        break;

    case kStateActive:
        SendKeepAlive();
        break;
    }
}

void Commissioner::HandleJoinerExpirationTimer(void)
{
    NextFireTime nextTime;

    for (Joiner &joiner : mJoiners)
    {
        if (joiner.mType == Joiner::kTypeUnused)
        {
            continue;
        }

        if (joiner.mExpirationTime <= nextTime.GetNow())
        {
            LogDebg("removing joiner due to timeout or successfully joined");
            RemoveJoinerEntry(joiner);
        }
        else
        {
            nextTime.UpdateIfEarlier(joiner.mExpirationTime);
        }
    }

    mJoinerExpirationTimer.FireAtIfEarlier(nextTime);
}

Error Commissioner::SendMgmtCommissionerGetRequest(const uint8_t *aTlvs, uint8_t aLength)
{
    Error                   error = kErrorNone;
    OwnedPtr<Coap::Message> message;

    message.Reset(Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriCommissionerGet));
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    if (aLength > 0)
    {
        SuccessOrExit(error = Tlv::AppendTlv(*message, Tlv::kGet, aTlvs, aLength));
    }

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleMgmtCommissionerGetResponse, this));
    message.Release();

    LogInfo("Sent %s to leader", UriToString<kUriCommissionerGet>());

exit:
    return error;
}

void Commissioner::HandleMgmtCommissionerGetResponse(Coap::Msg *aMsg, Error aResult)
{
    VerifyOrExit(aResult == kErrorNone && aMsg->GetCode() == Coap::kCodeChanged);
    LogInfo("Received %s response", UriToString<kUriCommissionerGet>());

exit:
    return;
}

Error Commissioner::SendMgmtCommissionerSetRequest(const CommissioningDataset &aDataset,
                                                   const uint8_t              *aTlvs,
                                                   uint8_t                     aLength)
{
    Error                   error = kErrorNone;
    OwnedPtr<Coap::Message> message;

    message.Reset(Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriCommissionerSet));
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    if (aDataset.IsLocatorSet())
    {
        SuccessOrExit(error = Tlv::Append<BorderAgentLocatorTlv>(*message, aDataset.GetLocator()));
    }

    if (aDataset.IsSessionIdSet())
    {
        SuccessOrExit(error = Tlv::Append<CommissionerSessionIdTlv>(*message, aDataset.GetSessionId()));
    }

    if (aDataset.IsSteeringDataSet())
    {
        const SteeringData &steeringData = aDataset.GetSteeringData();

        SuccessOrExit(error = SteeringDataTlv::AppendTo(*message, steeringData));
    }

    if (aDataset.IsJoinerUdpPortSet())
    {
        SuccessOrExit(error = Tlv::Append<JoinerUdpPortTlv>(*message, aDataset.GetJoinerUdpPort()));
    }

    if (aLength > 0)
    {
        SuccessOrExit(error = message->AppendBytes(aTlvs, aLength));
    }

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleMgmtCommissionerSetResponse, this));
    message.Release();

    LogInfo("Sent %s to leader", UriToString<kUriCommissionerSet>());

exit:
    return error;
}

void Commissioner::HandleMgmtCommissionerSetResponse(Coap::Msg *aMsg, Error aResult)
{
    Error   error;
    uint8_t state;

    SuccessOrExit(error = aResult);
    VerifyOrExit(aMsg->GetCode() == Coap::kCodeChanged && Tlv::Find<StateTlv>(aMsg->mMessage, state) == kErrorNone &&
                     state != StateTlv::kPending,
                 error = kErrorParse);

    OT_UNUSED_VARIABLE(error);
exit:
    LogInfo("Received %s response: %s", UriToString<kUriCommissionerSet>(),
            error == kErrorNone ? StateTlv::StateToString(static_cast<StateTlv::State>(state)) : ErrorToString(error));
}

Error Commissioner::SendPetition(void)
{
    Error                   error = kErrorNone;
    OwnedPtr<Coap::Message> message;

    mTransmitAttempts++;

    message.Reset(Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriLeaderPetition));
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<CommissionerIdTlv>(*message, mCommissionerId));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleLeaderPetitionResponse, this));
    message.Release();

    LogInfo("Sent %s", UriToString<kUriLeaderPetition>());

exit:
    return error;
}

void Commissioner::HandleLeaderPetitionResponse(Coap::Msg *aMsg, Error aResult)
{
    uint8_t state;
    bool    retransmit = false;

    VerifyOrExit(mState != kStateActive);
    VerifyOrExit(aResult == kErrorNone && aMsg->GetCode() == Coap::kCodeChanged,
                 retransmit = (mState == kStatePetition));

    LogInfo("Received %s response", UriToString<kUriLeaderPetition>());

    SuccessOrExit(Tlv::Find<StateTlv>(aMsg->mMessage, state));
    VerifyOrExit(state == StateTlv::kAccept, IgnoreError(Stop(kDoNotSendKeepAlive)));

    SuccessOrExit(Tlv::Find<CommissionerSessionIdTlv>(aMsg->mMessage, mSessionId));

    // reject this session by sending KeepAlive reject if commissioner is in disabled state
    // this could happen if commissioner is stopped by API during petitioning
    if (mState == kStateDisabled)
    {
        SendKeepAlive(mSessionId);
        ExitNow();
    }

    Get<Mle::Mle>().ComposeCommissionerAloc(mSessionId, mCommissionerAloc.GetAddress());
    Get<ThreadNetif>().AddUnicastAddress(mCommissionerAloc);

    SetState(kStateActive);

    mTransmitAttempts = 0;
    mTimer.Start(Time::SecToMsec(kKeepAliveTimeout) / 2);

exit:

    if (retransmit)
    {
        if (mTransmitAttempts >= kPetitionRetryCount)
        {
            IgnoreError(Stop(kDoNotSendKeepAlive));
        }
        else
        {
            mTimer.Start(Time::SecToMsec(kPetitionRetryDelay));
        }
    }
}

void Commissioner::SendKeepAlive(void) { SendKeepAlive(mSessionId); }

void Commissioner::SendKeepAlive(uint16_t aSessionId)
{
    Error                   error = kErrorNone;
    OwnedPtr<Coap::Message> message;

    message.Reset(Get<Tmf::Agent>().AllocateAndInitPriorityConfirmablePostMessage(kUriLeaderKeepAlive));
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(
        error = Tlv::Append<StateTlv>(*message, (mState == kStateActive) ? StateTlv::kAccept : StateTlv::kReject));

    SuccessOrExit(error = Tlv::Append<CommissionerSessionIdTlv>(*message, aSessionId));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToLeaderAloc(*message, HandleLeaderKeepAliveResponse, this));
    message.Release();

    LogInfo("Sent %s", UriToString<kUriLeaderKeepAlive>());

exit:
    LogWarnOnError(error, "send keep alive");
}

void Commissioner::HandleLeaderKeepAliveResponse(Coap::Msg *aMsg, Error aResult)
{
    uint8_t state;

    VerifyOrExit(mState == kStateActive);
    VerifyOrExit(aResult == kErrorNone && aMsg->GetCode() == Coap::kCodeChanged,
                 IgnoreError(Stop(kDoNotSendKeepAlive)));

    LogInfo("Received %s response", UriToString<kUriLeaderKeepAlive>());

    SuccessOrExit(Tlv::Find<StateTlv>(aMsg->mMessage, state));
    VerifyOrExit(state == StateTlv::kAccept, IgnoreError(Stop(kDoNotSendKeepAlive)));

    mTimer.Start(Time::SecToMsec(kKeepAliveTimeout) / 2);

exit:
    return;
}

template <> void Commissioner::HandleTmf<kUriRelayRx>(Coap::Msg &aMsg)
{
    Error                    error;
    uint16_t                 joinerPort;
    Ip6::InterfaceIdentifier joinerIid;
    uint16_t                 joinerRloc;
    Ip6::MessageInfo         joinerMessageInfo;
    OffsetRange              offsetRange;

    VerifyOrExit(mState == kStateActive, error = kErrorInvalidState);

    VerifyOrExit(aMsg.IsNonConfirmable());

    SuccessOrExit(error = Tlv::Find<JoinerUdpPortTlv>(aMsg.mMessage, joinerPort));
    SuccessOrExit(error = Tlv::Find<JoinerIidTlv>(aMsg.mMessage, joinerIid));
    SuccessOrExit(error = Tlv::Find<JoinerRouterLocatorTlv>(aMsg.mMessage, joinerRloc));

    SuccessOrExit(error = Tlv::FindTlvValueOffsetRange(aMsg.mMessage, Tlv::kJoinerDtlsEncapsulation, offsetRange));

    if (!Get<Tmf::SecureAgent>().IsConnectionActive())
    {
        Mac::ExtAddress receivedId;
        Joiner         *joiner;

        mJoinerIid = joinerIid;
        receivedId.SetFromIid(mJoinerIid);

        joiner = FindBestMatchingJoinerEntry(receivedId);
        VerifyOrExit(joiner != nullptr);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        // The joiner keeps the PAN it learned from the Discovery Response and is entrusted with
        // the key of the PAN it is actually on. Only start a session if that PAN is the one
        // assigned to this joiner.
        SuccessOrExit(error = CheckJoinerPanId(*joiner, receivedId, joinerRloc, aMsg.mMessage));
#endif

        Get<Tmf::SecureAgent>().SetPsk(joiner->mPskd);
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        LogMultiPan("mActiveJoiner set: prev=%s new type=%u assignedPan=0x%04x", mActiveJoiner ? "stale" : "null",
                    static_cast<unsigned>(joiner->mType), GetAssignedPanId(*joiner));
#endif
        mActiveJoiner = joiner;

        mJoinerSessionTimer.Start(kJoinerSessionTimeoutMillis);

        LogJoinerEntry("Starting new session with", *joiner);
        SignalJoinerEvent(kJoinerEventStart, joiner);
    }
    else
    {
        if (mJoinerIid != joinerIid)
        {
            LogNote("Ignore %s (%s, 0x%04x), session in progress with (%s, 0x%04x)", UriToString<kUriRelayRx>(),
                    joinerIid.ToString().AsCString(), joinerRloc, mJoinerIid.ToString().AsCString(), mJoinerRloc);

            ExitNow();
        }
    }

    mJoinerPort = joinerPort;
    mJoinerRloc = joinerRloc;

    LogInfo("Received %s (%s, 0x%04x)", UriToString<kUriRelayRx>(), mJoinerIid.ToString().AsCString(), mJoinerRloc);

    aMsg.mMessage.SetOffset(offsetRange.GetOffset());
    SuccessOrExit(error = aMsg.mMessage.SetLength(offsetRange.GetEndOffset()));

    Get<Mle::Mle>().ComposeMeshLocalAddress(mJoinerIid, joinerMessageInfo.GetPeerAddr());
    joinerMessageInfo.SetPeerPort(mJoinerPort);

    Get<Tmf::SecureAgent>().HandleReceive(aMsg.mMessage, joinerMessageInfo);

exit:
    return;
}

void Commissioner::HandleJoinerSessionTimer(void)
{
    if (mActiveJoiner != nullptr)
    {
        LogJoinerEntry("Timed out session with", *mActiveJoiner);
    }

    Get<Tmf::SecureAgent>().Disconnect();
}

template <> void Commissioner::HandleTmf<kUriDatasetChanged>(Coap::Msg &aMsg)
{
    VerifyOrExit(mState == kStateActive);
    VerifyOrExit(aMsg.IsConfirmable());

    LogInfo("Received %s", UriToString<kUriDatasetChanged>());

    SuccessOrExit(Get<Tmf::Agent>().SendAckResponse(aMsg));

    LogInfo("Sent %s ack", UriToString<kUriDatasetChanged>());

exit:
    return;
}

template <> void Commissioner::HandleTmf<kUriJoinerFinalize>(Coap::Msg &aMsg)
{
    StateTlv::State                state = StateTlv::kAccept;
    ProvisioningUrlTlv::StringType provisioningUrl;

    VerifyOrExit(mState == kStateActive);

    LogInfo("Received %s", UriToString<kUriJoinerFinalize>());

    switch (Tlv::Find<ProvisioningUrlTlv>(aMsg.mMessage, provisioningUrl))
    {
    case kErrorNone:
        if (!StringMatch(provisioningUrl, mProvisioningUrl))
        {
            state = StateTlv::kReject;
        }
        break;

    case kErrorNotFound:
        // Fail closed: when the commissioner has a provisioning URL
        // configured, a `JOIN_FIN.req` that omits the Provisioning URL TLV
        // must be rejected as well; otherwise the URL check is joiner-opt-in
        // and omitting the TLV skips it. Joiners that predate the TLV can
        // still join commissioners with no provisioning URL configured.
        if (mProvisioningUrl[0] != kNullChar)
        {
            state = StateTlv::kReject;
        }
        break;

    default:
        ExitNow();
    }

#if OPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE
    LogCertMessage("[THCI] direction=recv | type=JOIN_FIN.req |", aMsg.mMessage);
#endif

    SendJoinFinalizeResponse(aMsg.mMessage, state);

exit:
    return;
}

void Commissioner::SendJoinFinalizeResponse(const Coap::Message &aRequest, StateTlv::State aState)
{
    Error          error = kErrorNone;
    Coap::Message *message;

    message = Get<Tmf::SecureAgent>().AllocateAndInitPriorityResponseFor(aRequest);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    message->SetOffset(message->GetLength());
    message->SetSubType(Message::kSubTypeJoinerFinalizeResponse);

    SuccessOrExit(error = Tlv::Append<StateTlv>(*message, aState));

#if OPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE
    LogCertMessage("[THCI] direction=send | type=JOIN_FIN.rsp |", *message);
#endif

    SuccessOrExit(error = Get<Tmf::SecureAgent>().SendMessage(*message));

    SignalJoinerEvent(kJoinerEventFinalize, mActiveJoiner);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    if (mActiveJoiner != nullptr)
    {
        // This joiner is done commissioning: its PAN is no longer advertised for it.
        mActiveJoiner->mFinalized = true;
        SendCommissionerSet();
    }
#endif

    if ((mActiveJoiner != nullptr) && (mActiveJoiner->mType != Joiner::kTypeAny))
    {
        // Remove after kRemoveJoinerDelay (seconds)
        RemoveJoiner(*mActiveJoiner, kRemoveJoinerDelay);
    }

    LogInfo("Sent %s response", UriToString<kUriJoinerFinalize>());

exit:
    FreeMessageOnError(message, error);
}

Error Commissioner::SendRelayTransmit(void *aContext, Message &aMessage, const Ip6::MessageInfo &aMessageInfo)
{
    return static_cast<Commissioner *>(aContext)->SendRelayTransmit(aMessage, aMessageInfo);
}

Error Commissioner::SendRelayTransmit(Message &aMessage, const Ip6::MessageInfo &aMessageInfo)
{
    OT_UNUSED_VARIABLE(aMessageInfo);

    Error                   error = kErrorNone;
    OffsetRange             offsetRange;
    OwnedPtr<Coap::Message> message;
    Kek                     kek;

    Get<KeyManager>().ExtractKek(kek);

    message.Reset(Get<Tmf::Agent>().AllocateAndInitPriorityNonConfirmablePostMessage(kUriRelayTx));
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<JoinerUdpPortTlv>(*message, mJoinerPort));
    SuccessOrExit(error = Tlv::Append<JoinerIidTlv>(*message, mJoinerIid));
    SuccessOrExit(error = Tlv::Append<JoinerRouterLocatorTlv>(*message, mJoinerRloc));

    if (aMessage.GetSubType() == Message::kSubTypeJoinerFinalizeResponse)
    {
        SuccessOrExit(error = Tlv::Append<JoinerRouterKekTlv>(*message, kek));

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        // The PAN accepted for the joiner: the Joiner Router checks it
        // is the joiner's PAN and calculates that PAN's key itself.
        if (mActiveJoinerPanId != kNoAssignedPanId)
        {
            SuccessOrExit(error = Tlv::Append<MultiPanJoinerPanIdTlv>(*message, mActiveJoinerPanId));
        }
#endif
    }

    offsetRange.InitFromMessageFullLength(aMessage);
    SuccessOrExit(
        error = Tlv::AppendTlvWithValueFromMessage(*message, Tlv::kJoinerDtlsEncapsulation, aMessage, offsetRange));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageToRloc(*message, mJoinerRloc));
    message.Release();

    aMessage.Free();

exit:
    return error;
}

Error Commissioner::SendAnnounceBeginRequest(uint32_t            aChannelMask,
                                             uint8_t             aCount,
                                             uint16_t            aPeriod,
                                             const Ip6::Address &aAddress)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(IsActive(), error = kErrorInvalidState);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityPostMessageTo(kUriAnnounceBegin, aAddress);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<CommissionerSessionIdTlv>(*message, GetSessionId()));

    SuccessOrExit(error = ChannelMaskTlv::AppendTo(*message, aChannelMask));

    SuccessOrExit(error = Tlv::Append<CountTlv>(*message, aCount));
    SuccessOrExit(error = Tlv::Append<PeriodTlv>(*message, aPeriod));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageTo(*message, aAddress));

    LogInfo("Sent %s", UriToString<kUriAnnounceBegin>());

exit:
    FreeMessageOnError(message, error);
    return error;
}

Error Commissioner::SendEnergyScanQuery(uint32_t             aChannelMask,
                                        uint8_t              aCount,
                                        uint16_t             aPeriod,
                                        uint16_t             aScanDuration,
                                        const Ip6::Address  &aAddress,
                                        EnergyReportCallback aCallback,
                                        void                *aContext)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(IsActive(), error = kErrorInvalidState);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityPostMessageTo(kUriEnergyScan, aAddress);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<CommissionerSessionIdTlv>(*message, GetSessionId()));

    SuccessOrExit(error = ChannelMaskTlv::AppendTo(*message, aChannelMask));

    SuccessOrExit(error = Tlv::Append<CountTlv>(*message, aCount));
    SuccessOrExit(error = Tlv::Append<PeriodTlv>(*message, aPeriod));
    SuccessOrExit(error = Tlv::Append<ScanDurationTlv>(*message, aScanDuration));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageTo(*message, aAddress));

    LogInfo("Sent %s", UriToString<kUriEnergyScan>());

    mEnergyReportCallback.Set(aCallback, aContext);

exit:
    FreeMessageOnError(message, error);
    return error;
}

template <> void Commissioner::HandleTmf<kUriEnergyReport>(Coap::Msg &aMsg)
{
    uint32_t    mask;
    OffsetRange valueOffsetRange;
    uint8_t     results[kMaxEnergyScanResults];

    VerifyOrExit(aMsg.IsConfirmable());

    LogInfo("Received %s", UriToString<kUriEnergyReport>());

    SuccessOrExit(ChannelMaskTlv::FindIn(aMsg.mMessage, mask));

    SuccessOrExit(Tlv::FindTlvValueOffsetRange(aMsg.mMessage, Tlv::kEnergyList, valueOffsetRange));
    valueOffsetRange.ShrinkLength(sizeof(results));
    aMsg.mMessage.ReadBytes(valueOffsetRange, results);

    mEnergyReportCallback.InvokeIfSet(mask, results, static_cast<uint8_t>(valueOffsetRange.GetLength()));

    SuccessOrExit(Get<Tmf::Agent>().SendAckResponse(aMsg));

    LogInfo("Sent %s ack", UriToString<kUriEnergyReport>());

exit:
    return;
}

Error Commissioner::SendPanIdQuery(uint16_t              aPanId,
                                   uint32_t              aChannelMask,
                                   const Ip6::Address   &aAddress,
                                   PanIdConflictCallback aCallback,
                                   void                 *aContext)
{
    Error          error   = kErrorNone;
    Coap::Message *message = nullptr;

    VerifyOrExit(IsActive(), error = kErrorInvalidState);

    message = Get<Tmf::Agent>().AllocateAndInitPriorityPostMessageTo(kUriPanIdQuery, aAddress);
    VerifyOrExit(message != nullptr, error = kErrorNoBufs);

    SuccessOrExit(error = Tlv::Append<CommissionerSessionIdTlv>(*message, GetSessionId()));

    SuccessOrExit(error = ChannelMaskTlv::AppendTo(*message, aChannelMask));

    SuccessOrExit(error = Tlv::Append<PanIdTlv>(*message, aPanId));

    SuccessOrExit(error = Get<Tmf::Agent>().SendMessageTo(*message, aAddress));

    LogInfo("Sent %s", UriToString<kUriPanIdQuery>());

    mPanIdConflictCallback.Set(aCallback, aContext);

exit:
    FreeMessageOnError(message, error);
    return error;
}

template <> void Commissioner::HandleTmf<kUriPanIdConflict>(Coap::Msg &aMsg)
{
    uint16_t panId;
    uint32_t mask;

    VerifyOrExit(aMsg.IsConfirmable());

    LogInfo("Received %s", UriToString<kUriPanIdConflict>());

    SuccessOrExit(Tlv::Find<PanIdTlv>(aMsg.mMessage, panId));

    SuccessOrExit(ChannelMaskTlv::FindIn(aMsg.mMessage, mask));

    mPanIdConflictCallback.InvokeIfSet(panId, mask);

    SuccessOrExit(Get<Tmf::Agent>().SendAckResponse(aMsg));

    LogInfo("Sent %s response", UriToString<kUriPanIdConflict>());

exit:
    return;
}

// LCOV_EXCL_START

#if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_INFO)

const char *Commissioner::StateToString(State aState)
{
#define StateMapList(_)           \
    _(kStateDisabled, "disabled") \
    _(kStatePetition, "petition") \
    _(kStateActive, "active")

    DefineEnumStringArray(StateMapList);

    return kStrings[aState];
}

void Commissioner::LogJoinerEntry(const char *aAction, const Joiner &aJoiner) const
{
    switch (aJoiner.mType)
    {
    case Joiner::kTypeUnused:
        break;

    case Joiner::kTypeAny:
        LogInfo("%s Joiner (any, %s)", aAction, aJoiner.mPskd.GetAsCString());
        break;

    case Joiner::kTypeEui64:
        LogInfo("%s Joiner (eui64:%s, %s)", aAction, aJoiner.mSharedId.mEui64.ToString().AsCString(),
                aJoiner.mPskd.GetAsCString());
        break;

    case Joiner::kTypeDiscerner:
        LogInfo("%s Joiner (disc:%s, %s)", aAction, aJoiner.mSharedId.mDiscerner.ToString().AsCString(),
                aJoiner.mPskd.GetAsCString());
        break;
    }
}

#else

void Commissioner::LogJoinerEntry(const char *, const Joiner &) const {}

#endif // OT_SHOULD_LOG_AT(OT_LOG_LEVEL_INFO)

// LCOV_EXCL_STOP

} // namespace MeshCoP
} // namespace ot

#endif // OPENTHREAD_FTD && OPENTHREAD_CONFIG_COMMISSIONER_ENABLE
