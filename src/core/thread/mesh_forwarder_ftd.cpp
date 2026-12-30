/*
 *  Copyright (c) 2018, The OpenThread Authors.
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
 *   This file implements FTD-specific mesh forwarding of IPv6/6LoWPAN messages.
 */

#include "mesh_forwarder.hpp"

#if OPENTHREAD_FTD

#include "instance/instance.hpp"

namespace ot {

RegisterLogModule("MeshForwarder");

void MeshForwarder::DetermineDirectOrIndirectTx(Message &aMessage)
{
    switch (aMessage.GetType())
    {
    case Message::kTypeIp6:
    {
        Ip6::Header         ip6Header;
        const Ip6::Address &destination = ip6Header.GetDestination();

        IgnoreError(aMessage.Read(0, ip6Header));

        if (destination.IsMulticast())
        {
            // A non-link-local multicast message that does not
            // contain an MPL Option should only be forwarded to
            // children using indirect transmissions.
            if (destination.IsLinkLocalMulticast() || ip6Header.GetNextHeader() == Ip6::kProtoHopOpts)
            {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
                // Multi-PAN: a multicast forwarded for a device is not
                // broadcast at all when no PAN it may go to has an
                // rx-on child (see `SelectFirstBroadcastPanId()`).
                if (IsInPanScope(aMessage, Get<Mac::Mac>().GetPanId()) || (FindNextBroadcastPanId(aMessage, 0) != 0))
#endif
                {
                    aMessage.SetDirectTransmission();
                }
            }

            if (aMessage.GetSubType() != Message::kSubTypeMplRetransmission)
            {
                // Check if we need to forward the multicast message
                // to any sleepy child. This is skipped for MPL retx
                // (only the first MPL transmission is forwarded to
                // sleepy children).

                bool destinedForAll = ((destination == Get<Mle::Mle>().GetLinkLocalAllThreadNodesAddress()) ||
                                       (destination == Get<Mle::Mle>().GetRealmLocalAllThreadNodesAddress()));

                for (Child &child : Get<ChildTable>().Iterate(Child::kInStateValidOrRestoring))
                {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
                    // Multi-PAN: a multicast forwarded for a device
                    // goes to the sleepy children of the sender's
                    // network and of the networks linked to it.
                    if (!IsInPanScope(aMessage, child.GetPanIdOr(Get<Mac::Mac>().GetPanId())))
                    {
                        continue;
                    }
#endif

                    if (!child.IsRxOnWhenIdle() && (destinedForAll || child.HasIp6Address(destination)) &&
                        !child.HasIp6Address(ip6Header.GetSource()))
                    {
                        mIndirectSender.AddMessageForSleepyChild(aMessage, child);
                    }
                }
            }
        }
        else // Destination is unicast
        {
            Neighbor *neighbor = Get<NeighborTable>().FindNeighbor(destination);

            if ((neighbor != nullptr) && !neighbor->IsRxOnWhenIdle() && !aMessage.IsDirectTransmission() &&
                Get<ChildTable>().Contains(*neighbor))
            {
                Child &child = *static_cast<Child *>(neighbor);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
                // Multi-PAN: a packet for a sleepy child is queued
                // here, so its link is checked here. A refused packet
                // is left with no transmission and is then freed by
                // `SendMessage()`.
                if (!CheckPanLink(aMessage.GetOriginPanId(), child.GetPanIdOr(Get<Mac::Mac>().GetPanId())))
                {
                    LogMessage(kMessageDrop, aMessage, kErrorDrop);
                    break;
                }
#endif
                mIndirectSender.AddMessageForSleepyChild(aMessage, child);
            }
            else
            {
                aMessage.SetDirectTransmission();
            }
        }

        break;
    }

    case Message::kTypeSupervision:
    {
        Child *child = Get<ChildSupervisor>().GetDestination(aMessage);

        OT_ASSERT((child != nullptr) && !child->IsRxOnWhenIdle());
        mIndirectSender.AddMessageForSleepyChild(aMessage, *child);
        break;
    }

    default:
        aMessage.SetDirectTransmission();
        break;
    }
}

void MeshForwarder::HandleResolved(const Ip6::Address &aEid, Error aError)
{
    Ip6::Address ip6Dst;
    bool         didUpdate = false;

    for (Message &message : mSendQueue)
    {
        if (!message.IsResolvingAddress())
        {
            continue;
        }

        IgnoreError(message.Read(Ip6::Header::kDestinationFieldOffset, ip6Dst));

        if (ip6Dst != aEid)
        {
            continue;
        }

        if (aError != kErrorNone)
        {
            LogMessage(kMessageDrop, message, kErrorAddressQuery);
            FinalizeMessageDirectTx(message, kErrorAddressQuery);
            RemoveMessageIfNoPendingTx(message);
            continue;
        }

        message.SetResolvingAddress(false);
        didUpdate = true;
    }

    if (didUpdate)
    {
        mScheduleTransmissionTask.Post();
    }
}

Error MeshForwarder::EvictMessage(Message::Priority aPriority, EvictReason aEvictReason)
{
    Error    error = kErrorNotFound;
    Message *evict;

    error = RemoveUnsecureReassemblyMessage(aEvictReason);
    VerifyOrExit(error == kErrorNotFound);

#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
    error = RemoveAgedMessages();
    VerifyOrExit(error == kErrorNotFound);
#endif

    evict = FindMessageToEvict(kLowerPriorityThan, aPriority,
                               (aEvictReason == kEvictReasonDirectTxQueueAtLimit) ? Message::AcceptDirectTx
                                                                                  : Message::AcceptAny);

    if ((evict == nullptr) && (aEvictReason == kEvictReasonNoMessageBuffer))
    {
        evict = FindMessageToEvict(kEqualOrHigherPriorityThan, aPriority, Message::AcceptIndirectTx);
    }

    VerifyOrExit(evict != nullptr);
    error = kErrorNone;

    switch (aEvictReason)
    {
    case kEvictReasonDirectTxQueueAtLimit:
        FinalizeAndRemoveMessage(*evict, kErrorDrop, kMessageFullQueueEvict);
        break;

    case kEvictReasonNoMessageBuffer:
        FinalizeAndRemoveMessage(*evict, kErrorNoBufs, kMessageEvict);
        break;
    }

exit:
    return error;
}

Message *MeshForwarder::FindMessageToEvict(PriorityGuard aGuard, Message::Priority aPriority, Message::Checker aChecker)
{
    Message *evict            = nullptr;
    uint8_t  startPriority    = Message::kPriorityLow;
    uint8_t  afterEndPriority = Message::kNumPriorities;

    switch (aGuard)
    {
    case kLowerPriorityThan:
        afterEndPriority = aPriority;
        break;
    case kEqualOrHigherPriorityThan:
        startPriority = aPriority;
        break;
    }

    for (uint8_t priority = startPriority; priority < afterEndPriority; priority++)
    {
        for (Message *message            = mSendQueue.GetHeadForPriority(static_cast<Message::Priority>(priority));
             message != nullptr; message = message->GetNext())
        {
            if (message->GetPriority() != priority)
            {
                break;
            }

            if (!message->GetDoNotEvict() && aChecker(*message))
            {
                evict = message;
                ExitNow();
            }
        }
    }

exit:
    return evict;
}

void MeshForwarder::RemoveMessagesForChild(Child &aChild, Message::Checker aChecker)
{
    for (Message &message : mSendQueue)
    {
        if (!aChecker(message))
        {
            continue;
        }

        if (mIndirectSender.RemoveMessageFromSleepyChild(message, aChild) != kErrorNone)
        {
            const Neighbor *neighbor = nullptr;

            if (message.GetType() == Message::kTypeIp6)
            {
                Ip6::Header ip6header;

                IgnoreError(message.Read(0, ip6header));
                neighbor = Get<NeighborTable>().FindNeighbor(ip6header.GetDestination());
            }
            else if (message.GetType() == Message::kType6lowpan)
            {
                Lowpan::MeshHeader meshHeader;

                IgnoreError(meshHeader.ParseFrom(message));
                neighbor = Get<NeighborTable>().FindNeighbor(meshHeader.GetDestination());
            }

            if (&aChild == neighbor)
            {
                message.ClearDirectTransmission();
            }
        }

        RemoveMessageIfNoPendingTx(message);
    }
}

void MeshForwarder::FinalizeMessageIndirectTxs(Message &aMessage)
{
    VerifyOrExit(aMessage.IsIndirectTransmission());

    for (Child &child : Get<ChildTable>().Iterate(Child::kInStateAnyExceptInvalid))
    {
        IgnoreError(mIndirectSender.RemoveMessageFromSleepyChild(aMessage, child));
        VerifyOrExit(aMessage.IsIndirectTransmission());
    }

exit:
    return;
}

void MeshForwarder::RemoveDataResponseMessages(void)
{
    for (Message &message : mSendQueue)
    {
        if (message.IsMleCommand(Mle::kCommandDataResponse))
        {
            FinalizeAndRemoveMessage(message, kErrorDrop, kMessageDrop);
        }
    }
}

Error MeshForwarder::UpdateMeshRoute(Message &aMessage)
{
    Error              error = kErrorNone;
    Lowpan::MeshHeader meshHeader;
    Neighbor          *neighbor;
    uint16_t           nextHop;

    IgnoreError(meshHeader.ParseFrom(aMessage));

    nextHop = Get<RouterTable>().GetNextHop(meshHeader.GetDestination());

    if (nextHop != Mle::kInvalidRloc16)
    {
        neighbor = Get<NeighborTable>().FindNeighbor(nextHop);
    }
    else
    {
        neighbor = Get<NeighborTable>().FindNeighbor(meshHeader.GetDestination());
    }

    if (neighbor == nullptr)
    {
        ExitNow(error = kErrorDrop);
    }

    mMacAddrs.mDestination.SetShort(neighbor->GetRloc16());
    mMacAddrs.mSource.SetShort(Get<Mle::Mle>().GetRloc16());

    mAddMeshHeader = true;
    mMeshDest      = meshHeader.GetDestination();
    mMeshSource    = meshHeader.GetSource();

#if OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
    if (mMacAddrs.mDestination.GetShort() != mMeshDest)
    {
        mDelayNextTx = true;
    }
#endif

exit:
    return error;
}

Error MeshForwarder::UpdateIp6RouteFtd(const Ip6::Header &aIp6Header, Message &aMessage)
{
    Error     error = kErrorNone;
    Neighbor *neighbor;

    mMeshDest = Mle::kInvalidRloc16;

    if (aMessage.GetOffset() > 0)
    {
        mMeshDest = aMessage.GetMeshDest();
    }
    else if (Get<Mle::Mle>().IsRoutingLocator(aIp6Header.GetDestination()))
    {
        uint16_t rloc16 = aIp6Header.GetDestination().GetIid().GetLocator();

        VerifyOrExit(Mle::IsRouterIdValid(Mle::RouterIdFromRloc16(rloc16)), error = kErrorDrop);
        mMeshDest = rloc16;
    }
    else if (Get<Mle::Mle>().IsAnycastLocator(aIp6Header.GetDestination()))
    {
        uint16_t aloc16 = aIp6Header.GetDestination().GetIid().GetLocator();

        SuccessOrExit(error = Get<NetworkData::Leader>().AnycastLookup(aloc16, mMeshDest));

        // If the selected ALOC destination, `mMeshDest`, is a sleepy
        // child of this device, prepare the message for indirect tx
        // to the sleepy child and un-mark message for direct tx.

        if (Get<Mle::Mle>().IsRouterOrLeader() && Mle::IsChildRloc16(mMeshDest) &&
            Get<Mle::Mle>().HasMatchingRouterIdWith(mMeshDest))
        {
            Child *child = Get<ChildTable>().FindChild(mMeshDest, Child::kInStateValid);

            VerifyOrExit(child != nullptr, error = kErrorDrop);

            if (!child->IsRxOnWhenIdle())
            {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
                VerifyOrExit(CheckPanLink(aMessage.GetOriginPanId(), child->GetPanIdOr(Get<Mac::Mac>().GetPanId())),
                             error = kErrorDrop);
#endif
                mIndirectSender.AddMessageForSleepyChild(aMessage, *child);
                aMessage.ClearDirectTransmission();
            }
        }
    }
    else if ((neighbor = Get<NeighborTable>().FindNeighbor(aIp6Header.GetDestination())) != nullptr)
    {
        mMeshDest = neighbor->GetRloc16();
    }
    else if (Get<Ip6::Ip6>().IsOnLink(aIp6Header.GetDestination()))
    {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        // Multi-PAN: an Address Query sent to find the destination of
        // a packet goes where that packet may go, not to every
        // network.
        SuccessOrExit(
            error = Get<AddressResolver>().Resolve(aIp6Header.GetDestination(), mMeshDest, aMessage.GetOriginPanId()));
#else
        SuccessOrExit(error = Get<AddressResolver>().Resolve(aIp6Header.GetDestination(), mMeshDest));
#endif
    }
    else
    {
        SuccessOrExit(error = Get<NetworkData::Leader>().RouteLookup(aIp6Header.GetSource(),
                                                                     aIp6Header.GetDestination(), mMeshDest));
    }

    VerifyOrExit(mMeshDest != Mle::kInvalidRloc16, error = kErrorDrop);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    // Multi-PAN: a packet forwarded for a device goes on only if the
    // sender's network is the destination's network or is linked to
    // it. This is checked once per packet, when its first frame is
    // prepared and the destination is known. A refused packet is
    // dropped and nothing is sent back to its sender.
    if ((aMessage.GetOffset() == 0) && aMessage.IsDirectTransmission())
    {
        VerifyOrExit(CheckPanLink(aMessage.GetOriginPanId(), DetermineDestPanId(mMeshDest)), error = kErrorDrop);
    }
#endif

    mMeshSource = Get<Mle::Mle>().GetRloc16();

    VerifyOrExit(IsReachable(mMeshDest, aIp6Header), error = kErrorNoRoute);
    aMessage.SetMeshDest(mMeshDest);
    mMacAddrs.mDestination.SetShort(Get<RouterTable>().GetNextHop(mMeshDest));

    if (mMacAddrs.mDestination.GetShort() != mMeshDest)
    {
        // destination is not neighbor
        mMacAddrs.mSource.SetShort(mMeshSource);
        mAddMeshHeader = true;
#if OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
        mDelayNextTx = true;
#endif
    }

exit:
    return error;
}

void MeshForwarder::CheckReachabilityToSendIcmpError(const Message &aMessage, const Mac::Addresses &aMacAddrs)
{
    Ip6::Headers ip6Headers;
    Child       *child;

    VerifyOrExit(aMacAddrs.mSource.IsShort() && aMacAddrs.mDestination.IsShort());

    child = Get<ChildTable>().FindChild(aMacAddrs.mSource.GetShort(), Child::kInStateAnyExceptInvalid);
    VerifyOrExit((child == nullptr) || child->IsFullThreadDevice());

    SuccessOrExit(ip6Headers.ParseFrom(aMessage));

    VerifyOrExit(!ip6Headers.GetDestinationAddress().IsMulticast() &&
                 Get<NetworkData::Leader>().IsOnMesh(ip6Headers.GetDestinationAddress()));

    if (!IsReachable(aMacAddrs.mDestination.GetShort(), ip6Headers.GetIp6Header()))
    {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        SendDestinationUnreachable(aMacAddrs.mSource.GetShort(), ip6Headers, aMessage.GetOriginPanId());
#else
        SendDestinationUnreachable(aMacAddrs.mSource.GetShort(), ip6Headers);
#endif
    }

exit:
    return;
}

Error MeshForwarder::CheckReachabilityToSendIcmpError(RxInfo &aRxInfo)
{
    // Checks reachability to the destination, and if not reachable,
    // sends an ICMP6 destination unreachable error to the source.
    // Returns `kErrorNone` if reachable, `kErrorNoRoute` otherwise.

    Error error;

    error = aRxInfo.ParseIp6Headers();

    switch (error)
    {
    case kErrorNone:
        break;
    case kErrorNotFound:
        // Frame may not contain an IPv6 header.
        error = kErrorNone;
        OT_FALL_THROUGH;
    default:
        ExitNow();
    }

    if (!IsReachable(aRxInfo.GetDstAddr().GetShort(), aRxInfo.mIp6Headers.GetIp6Header()))
    {
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        SendDestinationUnreachable(aRxInfo.GetSrcAddr().GetShort(), aRxInfo.mIp6Headers, aRxInfo.mSrcPanId);
#else
        SendDestinationUnreachable(aRxInfo.GetSrcAddr().GetShort(), aRxInfo.mIp6Headers);
#endif
        error = kErrorNoRoute;
    }

exit:
    return error;
}

bool MeshForwarder::IsReachable(uint16_t aMeshDest, const Ip6::Header &aIp6Header) const
{
    bool isReachable = false;

    if (Get<Mle::Mle>().IsChild())
    {
        if (Get<Mle::Mle>().HasRloc16(aMeshDest))
        {
            isReachable = Get<ThreadNetif>().HasUnicastAddress(aIp6Header.GetDestination());
        }
        else
        {
            isReachable = true;
        }

        ExitNow();
    }

    if (Get<Mle::Mle>().HasRloc16(aMeshDest))
    {
        isReachable = Get<ThreadNetif>().HasUnicastAddress(aIp6Header.GetDestination()) ||
                      (Get<NeighborTable>().FindNeighbor(aIp6Header.GetDestination()) != nullptr);
        ExitNow();
    }

    if (Get<Mle::Mle>().HasMatchingRouterIdWith(aMeshDest))
    {
        isReachable = (Get<ChildTable>().FindChild(aMeshDest, Child::kInStateValidOrRestoring) != nullptr);
        ExitNow();
    }

    isReachable = (Get<RouterTable>().GetNextHop(aMeshDest) != Mle::kInvalidRloc16);

exit:
    return isReachable;
}

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
void MeshForwarder::SendDestinationUnreachable(uint16_t            aMeshSource,
                                               const Ip6::Headers &aIp6Headers,
                                               Mac::PanId          aOriginPanId)
{
    Ip6::MessageInfo messageInfo;

    // Multi-PAN: a device on a pool PAN is told nothing. A packet for
    // a device of a network that is not linked is dropped silently, so
    // an error for a destination that does not exist would tell the
    // sender which of the two it is.
    VerifyOrExit(!IsFromPoolNetwork(aOriginPanId));

    Get<Mle::Mle>().ComposeRloc(aMeshSource, messageInfo.GetPeerAddr());

    IgnoreError(Get<Ip6::Icmp>().SendError(Ip6::Icmp6Header::kTypeDstUnreach, Ip6::Icmp6Header::kCodeDstUnreachNoRoute,
                                           messageInfo, aIp6Headers, aOriginPanId));

exit:
    return;
}
#else
void MeshForwarder::SendDestinationUnreachable(uint16_t aMeshSource, const Ip6::Headers &aIp6Headers)
{
    Ip6::MessageInfo messageInfo;

    Get<Mle::Mle>().ComposeRloc(aMeshSource, messageInfo.GetPeerAddr());

    IgnoreError(Get<Ip6::Icmp>().SendError(Ip6::Icmp6Header::kTypeDstUnreach, Ip6::Icmp6Header::kCodeDstUnreachNoRoute,
                                           messageInfo, aIp6Headers));
}
#endif

void MeshForwarder::HandleMesh(RxInfo &aRxInfo)
{
    Error              error = kErrorNone;
    Lowpan::MeshHeader meshHeader;
    Mac::Address       neighborMacSource;

    // Security Check: only process Mesh Header frames that had security enabled.
    VerifyOrExit(aRxInfo.IsLinkSecurityEnabled(), error = kErrorSecurity);

    SuccessOrExit(error = meshHeader.ParseFrom(aRxInfo.mFrameData));

    neighborMacSource = aRxInfo.GetSrcAddr();

    // Switch the `aRxInfo.mMacAddrs` to the mesh header source/destination

    aRxInfo.mMacAddrs.mSource.SetShort(meshHeader.GetSource());
    aRxInfo.mMacAddrs.mDestination.SetShort(meshHeader.GetDestination());

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    // Multi-PAN: the mesh header source and the IPv6 source address
    // are written by the sender. They are checked before anything is
    // learned from them (the address cache, a child that has moved).
    SuccessOrExit(error = CheckRxSource(aRxInfo, &meshHeader));
#endif

    UpdateEidRlocCacheAndStaleChild(aRxInfo);

    if (Get<Mle::Mle>().HasRloc16(aRxInfo.GetDstAddr().GetShort()) ||
        Get<ChildTable>().HasMinimalChild(aRxInfo.GetDstAddr().GetShort()))
    {
        if (Lowpan::FragmentHeader::IsFragmentHeader(aRxInfo.mFrameData))
        {
            HandleFragment(aRxInfo);
        }
        else if (Lowpan::Lowpan::IsLowpanHc(aRxInfo.mFrameData))
        {
            HandleLowpanHc(aRxInfo);
        }
        else
        {
            ExitNow(error = kErrorParse);
        }
    }
    else if (meshHeader.GetHopsLeft() > 0)
    {
        OwnedPtr<Message> messagePtr;
        Message::Priority priority = Message::kPriorityNormal;

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        // Multi-PAN: a frame with a mesh header is forwarded as it is,
        // without going through the IPv6 layer, so its link is checked
        // here. The sender's network comes from the neighbor that sent
        // the frame, not from the mesh header source.
        VerifyOrExit(CheckPanLink(aRxInfo.mSrcPanId, DetermineDestPanId(aRxInfo.GetDstAddr().GetShort())),
                     error = kErrorDrop);
#endif

        ResolveRoutingLoops(neighborMacSource.GetShort(), aRxInfo.GetDstAddr().GetShort());

        SuccessOrExit(error = CheckReachabilityToSendIcmpError(aRxInfo));

        meshHeader.DecrementHopsLeft();

        GetForwardFramePriority(aRxInfo, priority);
        messagePtr.Reset(
            Get<MessagePool>().Allocate(Message::kType6lowpan, /* aReserveHeader */ 0, Message::Settings(priority)));
        VerifyOrExit(messagePtr != nullptr, error = kErrorNoBufs);

        SuccessOrExit(error = meshHeader.AppendTo(*messagePtr));
        SuccessOrExit(error = messagePtr->AppendData(aRxInfo.mFrameData));

        messagePtr->UpdateLinkInfoFrom(aRxInfo.mLinkInfo);
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
        messagePtr->SetOriginPanId(aRxInfo.mSrcPanId);
#endif

        LogMessage(kMessageReceive, *messagePtr, kErrorNone, &neighborMacSource);

#if OPENTHREAD_CONFIG_MULTI_RADIO
        // Since the message will be forwarded, we clear the radio
        // type on the message to allow the radio type for tx to be
        // selected later (based on the radios supported by the next
        // hop).
        messagePtr->ClearRadioType();
#endif

        SendMessage(messagePtr.PassOwnership());
    }

exit:

    if (error != kErrorNone)
    {
        LogInfo("Dropping rx mesh frame, error:%s, len:%d, src:%s, sec:%s", ErrorToString(error),
                aRxInfo.mFrameData.GetLength(), neighborMacSource.ToString().AsCString(),
                ToYesNo(aRxInfo.IsLinkSecurityEnabled()));
    }
}

void MeshForwarder::ResolveRoutingLoops(uint16_t aSourceRloc16, uint16_t aDestRloc16)
{
    // Resolves 2-hop routing loops.

    Router *router;

    if (aSourceRloc16 != Get<RouterTable>().GetNextHop(aDestRloc16))
    {
        ExitNow();
    }

    router = Get<RouterTable>().FindRouterByRloc16(aDestRloc16);
    VerifyOrExit(router != nullptr);

    router->SetNextHopToInvalid();
    Get<Mle::Mle>().ResetAdvertiseInterval();

exit:
    return;
}

void MeshForwarder::UpdateEidRlocCacheAndStaleChild(RxInfo &aRxInfo)
{
    Neighbor *neighbor;

    VerifyOrExit(aRxInfo.IsLinkSecurityEnabled());
    VerifyOrExit(!aRxInfo.GetDstAddr().IsBroadcast() && aRxInfo.GetSrcAddr().IsShort());

    SuccessOrExit(aRxInfo.ParseIp6Headers());

    if (!aRxInfo.mIp6Headers.GetSourceAddress().GetIid().IsLocator() &&
        Get<NetworkData::Leader>().IsOnMesh(aRxInfo.mIp6Headers.GetSourceAddress()))
    {
        // FTDs MAY add/update EID-to-RLOC Map Cache entries by
        // inspecting packets being received only for on mesh
        // addresses.

        Get<AddressResolver>().UpdateSnoopedCacheEntry(
            aRxInfo.mIp6Headers.GetSourceAddress(), aRxInfo.GetSrcAddr().GetShort(), aRxInfo.GetDstAddr().GetShort());
    }

    // Detect if a former child has moved to a new parent by
    // inspecting the received message.

    neighbor = Get<NeighborTable>().FindNeighbor(aRxInfo.mIp6Headers.GetSourceAddress());
    VerifyOrExit(neighbor != nullptr && !neighbor->IsFullThreadDevice());

    if (!Get<Mle::Mle>().HasMatchingRouterIdWith(aRxInfo.GetSrcAddr().GetShort()))
    {
        Get<Mle::Mle>().RemoveNeighbor(*neighbor);
    }

exit:
    return;
}

void MeshForwarder::UpdateFragmentPriority(Lowpan::FragmentHeader &aFragmentHeader,
                                           uint16_t                aFragmentLength,
                                           uint16_t                aSrcRloc16,
                                           Message::Priority       aPriority)
{
    FwdFrameInfo *entry;

    entry = FindFwdFrameInfoEntry(aSrcRloc16, aFragmentHeader.GetDatagramTag());

    if (entry == nullptr)
    {
        VerifyOrExit(aFragmentHeader.GetDatagramOffset() == 0);

        entry = mFwdFrameInfoArray.PushBack();
        VerifyOrExit(entry != nullptr);

        entry->Init(aSrcRloc16, aFragmentHeader.GetDatagramTag(), aPriority);
        Get<TimeTicker>().RegisterReceiver(TimeTicker::kMeshForwarder);

        ExitNow();
    }

#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
    OT_UNUSED_VARIABLE(aFragmentLength);
#else
    // We can remove the entry in `mFwdFrameInfoArray` if it is the
    // last fragment. But if "delay aware active queue management" is
    // used we need to keep entry until the message is sent.
    if (aFragmentHeader.GetDatagramOffset() + aFragmentLength >= aFragmentHeader.GetDatagramSize())
    {
        mFwdFrameInfoArray.Remove(*entry);
    }
    else
#endif
    {
        entry->ResetLifetime();
    }

exit:
    return;
}

void MeshForwarder::FwdFrameInfo::Init(uint16_t aSrcRloc16, uint16_t aDatagramTag, Message::Priority aPriority)
{
    mSrcRloc16   = aSrcRloc16;
    mDatagramTag = aDatagramTag;
    mLifetime    = kLifetime;
    mPriority    = aPriority;
#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
    mShouldDrop = false;
#endif
}

bool MeshForwarder::FwdFrameInfo::Matches(const Info &aInfo) const
{
    return (mSrcRloc16 == aInfo.mSrcRloc16) && (mDatagramTag == aInfo.mDatagramTag);
}

MeshForwarder::FwdFrameInfo *MeshForwarder::FindFwdFrameInfoEntry(uint16_t aSrcRloc16, uint16_t aDatagramTag)
{
    FwdFrameInfo::Info info;

    info.mSrcRloc16   = aSrcRloc16;
    info.mDatagramTag = aDatagramTag;

    return mFwdFrameInfoArray.FindMatching(info);
}

bool MeshForwarder::UpdateFwdFrameInfoArrayOnTimeTick(void)
{
    for (FwdFrameInfo &entry : mFwdFrameInfoArray)
    {
        entry.DecrementLifetime();
    }

    mFwdFrameInfoArray.RemoveAllMatching(FwdFrameInfo::kIsExpired);

    return !mFwdFrameInfoArray.IsEmpty();
}

Error MeshForwarder::GetFragmentPriority(Lowpan::FragmentHeader &aFragmentHeader,
                                         uint16_t                aSrcRloc16,
                                         Message::Priority      &aPriority)
{
    Error               error = kErrorNone;
    const FwdFrameInfo *entry = FindFwdFrameInfoEntry(aSrcRloc16, aFragmentHeader.GetDatagramTag());

    VerifyOrExit(entry != nullptr, error = kErrorNotFound);
    aPriority = entry->GetPriority();

exit:
    return error;
}

void MeshForwarder::GetForwardFramePriority(RxInfo &aRxInfo, Message::Priority &aPriority)
{
    // Determines the message priority to use for forwarding a
    // received mesh-header LowPAN frame towards its final
    // destination.

    Error                  error      = kErrorNone;
    bool                   isFragment = false;
    Lowpan::FragmentHeader fragmentHeader;
    FrameData              savedFrameData;

    // We save the `aRxInfo.mFrameData` before parsing the fragment
    // header which may update it to skip over the parsed header. We
    // restore the original frame data on `aRxInfo` before
    // returning.

    savedFrameData = aRxInfo.mFrameData;

    if (fragmentHeader.ParseFrom(aRxInfo.mFrameData) == kErrorNone)
    {
        isFragment = true;

        if (fragmentHeader.GetDatagramOffset() > 0)
        {
            // Get priority from the pre-buffered info
            ExitNow(error = GetFragmentPriority(fragmentHeader, aRxInfo.GetSrcAddr().GetShort(), aPriority));
        }
    }

    // Get priority from IPv6 header or UDP destination port directly
    error = GetFramePriority(aRxInfo, aPriority);

exit:
    LogDebgOnError(error, "get forwarded frame priority %s", aRxInfo.ToString().AsCString());

    if ((error == kErrorNone) && isFragment)
    {
        UpdateFragmentPriority(fragmentHeader, aRxInfo.mFrameData.GetLength(), aRxInfo.GetSrcAddr().GetShort(),
                               aPriority);
    }

    aRxInfo.mFrameData = savedFrameData;
}

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE

bool MeshForwarder::IsMultiPanBroadcast(const Message &aMessage, const Mac::Address &aMacDest) const
{
    // Indicates whether a direct transmission is a broadcast that a
    // Multi-PAN router sends once per PAN with an rx-on child.
    //
    // Children on Multi-PAN pool PANs only accept frames for their
    // own PAN, secured with that PAN's MAC key (the MAC key is picked
    // from the frame's PAN), so a broadcast on the router's own PAN
    // never reaches them. This covers link-secured IPv6 broadcasts
    // (multicast data, including MPL). MLE broadcasts are excluded:
    // they are not link-secured and use the router's own PAN/MLE key.
    // Sleepy and CSL children get multicasts as indirect unicast
    // frames, which already use the child's PAN.

    return aMacDest.IsBroadcast() && (aMessage.GetType() == Message::kTypeIp6) && aMessage.IsLinkSecurityEnabled() &&
           !aMessage.IsSubTypeMle() && Get<Mle::Mle>().IsRouterOrLeader();
}

Mac::PanId MeshForwarder::FindNextBroadcastPanId(const Message &aMessage, Mac::PanId aPanId) const
{
    // Finds the PAN of the next broadcast copy of `aMessage` after
    // the one on `aPanId` (zero for the copy on the router's own
    // PAN): the lowest PAN ID above `aPanId` among the PANs of rx-on
    // children, other than the router's own PAN. Copies go out in
    // increasing PAN ID order, so each PAN gets one copy even if the
    // child table changes between copies. Returns zero if there is
    // none.
    //
    // A multicast forwarded for a device gets copies only on the
    // sender's network and on the networks linked to it. A multicast
    // of the router itself goes to every PAN.

    Mac::PanId ownPanId  = Get<Mac::Mac>().GetPanId();
    Mac::PanId nextPanId = 0;

    for (const Child &child : Get<ChildTable>().Iterate(Child::kInStateValidOrRestoring))
    {
        Mac::PanId childPanId = child.GetPanId();

        if (!child.IsRxOnWhenIdle() || (childPanId == 0) || (childPanId == ownPanId) || (childPanId <= aPanId))
        {
            continue;
        }

        if (!Get<Mac::Mac>().IsPanIdInList(childPanId))
        {
            continue;
        }

        if (!IsInPanScope(aMessage, childPanId))
        {
            continue;
        }

        if ((nextPanId == 0) || (childPanId < nextPanId))
        {
            nextPanId = childPanId;
        }
    }

    return nextPanId;
}

Mac::PanId MeshForwarder::DetermineSenderPanId(const Mac::Address &aMacSource, Neighbor *&aSender) const
{
    // Determines the network of the neighbor that sent a received
    // frame, as the PAN ID of that network.
    //
    // A child is on the PAN of its child entry. This is the PAN whose
    // key the MAC used to check the frame (`Mac::DeterminePeerPanId()`),
    // so the sender holds the key of the network it is counted in.
    // The PAN ID written in the frame header is not used. A router is
    // on the router's own PAN (the main network). A sender that is
    // not a neighbor is on no network.

    Mac::PanId panId = PanLinkTable::kPanIdNone;

    aSender = Get<NeighborTable>().FindNeighbor(aMacSource, Neighbor::kInStateAnyExceptInvalid);
    VerifyOrExit(aSender != nullptr);

    panId = Get<Mac::Mac>().GetPanId();

    if (Get<ChildTable>().Contains(*aSender))
    {
        panId = static_cast<const Child *>(aSender)->GetPanIdOr(panId);
    }

exit:
    return panId;
}

bool MeshForwarder::IsFromPoolNetwork(Mac::PanId aOriginPanId) const
{
    // Indicates whether a message came from a network on a pool PAN:
    // not a message of this device (zero), not one of the main
    // network, and not one of a sender that is on no network.

    return (aOriginPanId != 0) && (aOriginPanId != Get<Mac::Mac>().GetPanId()) &&
           (aOriginPanId != PanLinkTable::kPanIdNone);
}

Error MeshForwarder::CheckRxSource(RxInfo &aRxInfo, const Lowpan::MeshHeader *aMeshHeader)
{
    // Checks the source addresses that the sender of a received frame
    // wrote itself: the source of the mesh header, if there is one,
    // and the IPv6 source address, if the frame holds an IPv6 header
    // (every frame but the later fragments of a packet).
    //
    // The router knows who sent the frame from the key that secured
    // it (`aRxInfo.mSender`). Without this check a device could send a
    // packet in the name of a device of another network: the reply
    // then goes to that device, and the router itself would take the
    // packet as a sign that the other device has moved, and learn a
    // wrong place for its address.
    //
    // Frames without link security are not checked: they are MLE and
    // joining messages, which have their own security, and nothing
    // else is taken from them.

    Error     error  = kErrorNone;
    Neighbor *sender = aRxInfo.mSender;
    uint32_t  count;

    VerifyOrExit((sender != nullptr) && aRxInfo.IsLinkSecurityEnabled());

    if (aMeshHeader != nullptr)
    {
        // A child sends for itself only. Another router sends for
        // itself and for the devices behind it, never for this router
        // or its children.
        bool isAllowed = Get<ChildTable>().Contains(*sender)
                             ? (aMeshHeader->GetSource() == sender->GetRloc16())
                             : !Get<Mle::Mle>().HasMatchingRouterIdWith(aMeshHeader->GetSource());

        if (!isAllowed)
        {
            if (Get<PanLinkTable>().RecordSourceDrop(count))
            {
                LogWarn(
                    "Multi-PAN: frame of 0x%04x (PAN 0x%04x) dropped, mesh source 0x%04x not its own (%lu in total)",
                    sender->GetRloc16(), aRxInfo.mSrcPanId, aMeshHeader->GetSource(), ToUlong(count));
            }

            ExitNow(error = kErrorDrop);
        }
    }

    SuccessOrExit(aRxInfo.ParseIp6Headers());

    if (!IsIp6SourceAllowed(*sender, aRxInfo.mIp6Headers.GetSourceAddress()))
    {
        if (Get<PanLinkTable>().RecordSourceDrop(count))
        {
            // Kept short: a log line holds about 150 characters.
            LogWarn("Multi-PAN: packet of 0x%04x (PAN 0x%04x) dropped, source %s not its own (%lu in total)",
                    sender->GetRloc16(), aRxInfo.mSrcPanId,
                    aRxInfo.mIp6Headers.GetSourceAddress().ToString().AsCString(), ToUlong(count));
        }

        ExitNow(error = kErrorDrop);
    }

exit:
    return error;
}

bool MeshForwarder::IsIp6SourceAllowed(Neighbor &aSender, const Ip6::Address &aSource)
{
    // Indicates whether the neighbor `aSender` may send a packet with
    // the IPv6 source address `aSource`.
    //
    // A child may use:
    //  - its link-local address (from its extended address);
    //  - its RLOC;
    //  - an address it has registered (a minimal device registers all
    //    its other addresses with its parent);
    //  - if it is a full Thread device, which registers nothing, any
    //    other address that neither this router nor a child of
    //    another network holds. The address is then noted as held by
    //    this child, so the first holder keeps it.
    //
    // Another router is on the main network and sends for the devices
    // behind it. It may use any address that is not one of this
    // router or of a child of this router on a pool PAN.

    bool       isAllowed = false;
    Mac::PanId ownPanId  = Get<Mac::Mac>().GetPanId();
    bool       isChild   = Get<ChildTable>().Contains(aSender);
    Child     *child     = isChild ? static_cast<Child *>(&aSender) : nullptr;
    Mac::PanId senderPan = isChild ? child->GetPanIdOr(ownPanId) : ownPanId;

    VerifyOrExit(!aSource.IsUnspecified() && !aSource.IsMulticast() && !aSource.IsLoopback());

    if (aSource.IsLinkLocalUnicast())
    {
        Mac::ExtAddress extAddress;

        extAddress.SetFromIid(aSource.GetIid());
        ExitNow(isAllowed = (extAddress == aSender.GetExtAddress()));
    }

    if (Get<Mle::Mle>().IsMeshLocalAddress(aSource) && aSource.GetIid().IsLocator())
    {
        uint16_t locator = aSource.GetIid().GetLocator();

        // An anycast locator is never a source address.
        VerifyOrExit(aSource.GetIid().IsRoutingLocator());
        ExitNow(isAllowed =
                    isChild ? (locator == aSender.GetRloc16()) : !Get<Mle::Mle>().HasMatchingRouterIdWith(locator));
    }

    if (isChild)
    {
        if (child->HasIp6Address(aSource))
        {
            ExitNow(isAllowed = true);
        }

        VerifyOrExit(child->IsFullThreadDevice());
    }

    VerifyOrExit(!Get<ChildTable>().IsAddressHeldOutsideNetwork(aSource, senderPan));

    isAllowed = true;

    if (isChild)
    {
        IgnoreError(child->AddIp6Address(aSource));
    }

exit:
    return isAllowed;
}

Mac::PanId MeshForwarder::DetermineDestPanId(uint16_t aMeshDest) const
{
    // Determines the network of the device a forwarded packet is for,
    // as the PAN ID of that network: the PAN of the child entry for a
    // child of this router, and the router's own PAN (the main
    // network) for everything else, i.e. other routers and their
    // children.

    Mac::PanId panId = Get<Mac::Mac>().GetPanId();

    if (Mle::IsChildRloc16(aMeshDest) && Get<Mle::Mle>().HasMatchingRouterIdWith(aMeshDest))
    {
        const Child *child = Get<ChildTable>().FindChild(aMeshDest, Child::kInStateAnyExceptInvalid);

        if (child != nullptr)
        {
            panId = child->GetPanIdOr(panId);
        }
    }

    return panId;
}

Error MeshForwarder::SelectFirstBroadcastPanId(Message &aMessage)
{
    // Chooses the PAN of the first broadcast copy of `aMessage`. The
    // copy on the router's own PAN comes first (broadcast PAN zero).
    // A multicast forwarded for a device whose network is not linked
    // to the main network skips that copy and starts on the first PAN
    // it may go to. If there is none, there is nothing to send.

    Error      error = kErrorNone;
    Mac::PanId panId;

    VerifyOrExit((aMessage.GetOffset() == 0) && (aMessage.GetBroadcastPanId() == 0));
    VerifyOrExit(!IsInPanScope(aMessage, Get<Mac::Mac>().GetPanId()));

    panId = FindNextBroadcastPanId(aMessage, 0);
    VerifyOrExit(panId != 0, error = kErrorDrop);

    aMessage.SetBroadcastPanId(panId);

    // `ScheduleTransmissionTask()` resets the tx status only for the
    // copy on the router's own PAN, which this message does not have.
    aMessage.SetTxSuccess(true);

exit:
    return error;
}

bool MeshForwarder::IsInPanScope(const Message &aMessage, Mac::PanId aDstPanId) const
{
    // Indicates whether `aMessage` may go to the network `aDstPanId`.
    // A message of this device (origin PAN zero) may go anywhere. A
    // message forwarded for a device may go to the sender's network
    // and to the networks linked to it.

    Mac::PanId srcPanId = aMessage.GetOriginPanId();

    return (srcPanId == 0) || Get<PanLinkTable>().IsAllowed(srcPanId, aDstPanId);
}

bool MeshForwarder::CheckPanLink(Mac::PanId aSrcPanId, Mac::PanId aDstPanId)
{
    // Indicates whether a unicast packet that came from the network
    // `aSrcPanId` (zero for a packet of this device) may be forwarded
    // to the network `aDstPanId`. A refusal is counted and logged.

    bool allowed = (aSrcPanId == 0) || Get<PanLinkTable>().IsAllowed(aSrcPanId, aDstPanId);

    if (!allowed)
    {
        Get<PanLinkTable>().RecordRefusal(aSrcPanId, aDstPanId);
    }

    return allowed;
}

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE

// LCOV_EXCL_START

#if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_NOTE)

Error MeshForwarder::LogMeshFragmentHeader(MessageAction       aAction,
                                           const Message      &aMessage,
                                           const Mac::Address *aMacAddress,
                                           Error               aError,
                                           uint16_t           &aOffset,
                                           Mac::Addresses     &aMeshAddrs,
                                           LogLevel            aLogLevel)
{
    Error                     error             = kErrorFailed;
    bool                      hasFragmentHeader = false;
    Lowpan::MeshHeader        meshHeader;
    Lowpan::FragmentHeader    fragmentHeader;
    uint16_t                  headerLength;
    String<kMaxLogStringSize> string;

    SuccessOrExit(meshHeader.ParseFrom(aMessage, headerLength));

    aMeshAddrs.mSource.SetShort(meshHeader.GetSource());
    aMeshAddrs.mDestination.SetShort(meshHeader.GetDestination());

    aOffset = headerLength;

    if (fragmentHeader.ParseFrom(aMessage, aOffset, headerLength) == kErrorNone)
    {
        hasFragmentHeader = true;
        aOffset += headerLength;
    }

    string.Append("%s mesh frame, len:%u, ", MessageActionToString(aAction, aError), aMessage.GetLength());

    AppendMacAddrToLogString(string, aAction, aMacAddress);

    string.Append("msrc:%s, mdst:%s, hops:%d, frag:%s, ", aMeshAddrs.mSource.ToString().AsCString(),
                  aMeshAddrs.mDestination.ToString().AsCString(),
                  meshHeader.GetHopsLeft() + ((aAction == kMessageReceive) ? 1 : 0), ToYesNo(hasFragmentHeader));

    AppendSecErrorPrioRssRadioLabelsToLogString(string, aAction, aMessage, aError);

    LogAt(aLogLevel, "%s", string.AsCString());

    if (hasFragmentHeader)
    {
        LogAt(aLogLevel, "    Frag tag:%04x, offset:%d, size:%d", fragmentHeader.GetDatagramTag(),
              fragmentHeader.GetDatagramOffset(), fragmentHeader.GetDatagramSize());

        VerifyOrExit(fragmentHeader.GetDatagramOffset() == 0);
    }

    error = kErrorNone;

exit:
    return error;
}

void MeshForwarder::LogMeshIpHeader(const Message        &aMessage,
                                    uint16_t              aOffset,
                                    const Mac::Addresses &aMeshAddrs,
                                    LogLevel              aLogLevel)
{
    Ip6::Headers headers;

    SuccessOrExit(headers.DecompressFrom(aMessage, aOffset, aMeshAddrs));

    LogAt(aLogLevel, "    IPv6 %s msg, chksum:%04x, ecn:%s, prio:%s", Ip6::Ip6::IpProtoToString(headers.GetIpProto()),
          headers.GetChecksum(), Ip6::Ip6::EcnToString(headers.GetEcn()), MessagePriorityToString(aMessage));

    LogIp6SourceDestAddresses(headers, aLogLevel);

exit:
    return;
}

void MeshForwarder::LogMeshMessage(MessageAction       aAction,
                                   const Message      &aMessage,
                                   const Mac::Address *aMacAddress,
                                   Error               aError,
                                   LogLevel            aLogLevel)
{
    uint16_t       offset;
    Mac::Addresses meshAddrs;

    SuccessOrExit(LogMeshFragmentHeader(aAction, aMessage, aMacAddress, aError, offset, meshAddrs, aLogLevel));

    // When log action is `kMessageTransmit` we do not include
    // the IPv6 header info in the logs, as the same info is
    // logged when the same Mesh Header message was received
    // and info about it was logged.

    VerifyOrExit(aAction != kMessageTransmit);

    LogMeshIpHeader(aMessage, offset, meshAddrs, aLogLevel);

exit:
    return;
}

#endif // #if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_NOTE)

// LCOV_EXCL_STOP

} // namespace ot

#endif // OPENTHREAD_FTD
