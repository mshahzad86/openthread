/*
 *  Copyright (c) 2025, The OpenThread Authors.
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
 *   This file includes implementation of `MessageFramer`.
 */

#include "message_framer.hpp"

#include "instance/instance.hpp"
#include "thread/device_assignment.hpp"

namespace ot {

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
RegisterLogModule("MsgFramer");
#endif

MessageFramer::MessageFramer(Instance &aInstance)
    : InstanceLocator(aInstance)
{
    mFragTag = Random::NonCrypto::Generate<uint16_t>();
}

void MessageFramer::DetermineMacSourceAddress(const Ip6::Address &aIp6Addr, Mac::Addresses &aMacAddrs) const
{
    aMacAddrs.mSource.SetExtendedFromIid(aIp6Addr.GetIid());

    if (aMacAddrs.mSource.GetExtended() != Get<Mac::Mac>().GetExtAddress())
    {
        aMacAddrs.mSource.SetShort(Get<Mac::Mac>().GetShortAddress());
    }
}

void MessageFramer::PrepareMacHeaders(Mac::TxFrame &aTxFrame, Mac::TxFrame::BuildInfo &aBuildInfo)
{
    Mac::TxFrame::PayloadBuilder builder;

    PrepareMacHeaders(aTxFrame, aBuildInfo, builder, nullptr);
}

void MessageFramer::PrepareMacHeaders(Mac::TxFrame                 &aTxFrame,
                                      Mac::TxFrame::BuildInfo      &aBuildInfo,
                                      Mac::TxFrame::PayloadBuilder &aPayloadBuilder,
                                      const Message                *aMessage)
{
    const Neighbor *neighbor;

    aBuildInfo.mVersion = Mac::Frame::kVersion2006;

#if OPENTHREAD_CONFIG_MAC_HEADER_IE_SUPPORT

#if (OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE) || OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE || \
    OPENTHREAD_CONFIG_MLE_LINK_METRICS_INITIATOR_ENABLE

    //- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
    // Determine frame version and Header IE entries

    neighbor = Get<NeighborTable>().FindNeighbor(aBuildInfo.mAddrs.mDestination);

    if (neighbor == nullptr)
    {
    }
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
    else if (Get<Mac::Mac>().IsCslEnabled())
    {
        aBuildInfo.mAppendCslIe = true;
        aBuildInfo.mVersion     = Mac::Frame::kVersion2015;
    }
#endif
#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE
    else if ((Get<ChildTable>().Contains(*neighbor) && static_cast<const Child *>(neighbor)->IsCslSynchronized()))
    {
        aBuildInfo.mVersion = Mac::Frame::kVersion2015;
    }
#endif
#if OPENTHREAD_CONFIG_MLE_LINK_METRICS_INITIATOR_ENABLE
    else if (neighbor->IsEnhAckProbingActive())
    {
        aBuildInfo.mVersion = Mac::Frame::kVersion2015;
    }
#endif

#endif // (OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE) || OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
       // || OPENTHREAD_CONFIG_MLE_LINK_METRICS_INITIATOR_ENABLE

#if OPENTHREAD_CONFIG_TIME_SYNC_ENABLE
    if ((aMessage != nullptr) && aMessage->IsTimeSync())
    {
        aBuildInfo.mAppendTimeIe = true;
        aBuildInfo.mVersion      = Mac::Frame::kVersion2015;
    }
#endif

    aBuildInfo.mEmptyPayload = (aMessage == nullptr) || (aMessage->GetLength() == 0);

#endif // OPENTHREAD_CONFIG_MAC_HEADER_IE_SUPPORT

    //- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
    // Prepare MAC headers and init `aPayloadBuilder`.

    aTxFrame.PrepareHeaders(aBuildInfo, aPayloadBuilder);

    OT_UNUSED_VARIABLE(aMessage);
    OT_UNUSED_VARIABLE(neighbor);
}

void MessageFramer::PrepareEmptyFrame(Mac::TxFrame &aFrame, const Mac::Address &aMacDest, bool aAckRequest)
{
    Mac::TxFrame::BuildInfo buildInfo;

    buildInfo.mAddrs.mSource.SetShort(Get<Mac::Mac>().GetShortAddress());

    if (buildInfo.mAddrs.mSource.IsShortAddrInvalid() || aMacDest.IsExtended())
    {
        buildInfo.mAddrs.mSource.SetExtended(Get<Mac::Mac>().GetExtAddress());
    }

    buildInfo.mAddrs.mDestination = aMacDest;
    buildInfo.mPanIds.SetBothSourceDestination(DeterminePanId(aMacDest, kValidNeighborOnly));

    buildInfo.mType          = Mac::Frame::kTypeData;
    buildInfo.mSecurityLevel = Mac::Frame::kSecurityEncMic32;
    buildInfo.mKeyIdMode     = Mac::Frame::kKeyIdMode1;

    PrepareMacHeaders(aFrame, buildInfo);

    aFrame.SetAckRequest(aAckRequest);
}

uint16_t MessageFramer::PrepareFrame(Mac::TxFrame         &aFrame,
                                     Message              &aMessage,
                                     const Mac::Addresses &aMacAddrs,
                                     bool                  aAddMeshHeader,
                                     uint16_t              aMeshSource,
                                     uint16_t              aMeshDest,
                                     bool                  aAddFragHeader)
{
    Mac::TxFrame::BuildInfo      buildInfo;
    Mac::TxFrame::PayloadBuilder frameBuilder;
    uint16_t                     payloadLength;
    uint16_t                     origMsgOffset;
    uint16_t                     nextOffset;

start:
    buildInfo.Clear();

    if (aMessage.IsLinkSecurityEnabled())
    {
        buildInfo.mSecurityLevel = Mac::Frame::kSecurityEncMic32;

        if (aMessage.GetSubType() == Message::kSubTypeJoinerEntrust)
        {
            buildInfo.mKeyIdMode = Mac::Frame::kKeyIdMode0;
        }
        else if (aMessage.IsMleCommand(Mle::kCommandAnnounce))
        {
            buildInfo.mKeyIdMode = Mac::Frame::kKeyIdMode2;
        }
        else
        {
            buildInfo.mKeyIdMode = Mac::Frame::kKeyIdMode1;
        }
    }

    buildInfo.mPanIds.SetBothSourceDestination(DeterminePanId(aMacAddrs.mDestination, kAnyPeer));

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
    // Multi-PAN: a broadcast is sent once per PAN that has an rx-on
    // child (see `MeshForwarder`); the message holds the PAN of the
    // copy being sent, zero meaning the router's own PAN.
    if (aMacAddrs.mDestination.IsBroadcast() && (aMessage.GetBroadcastPanId() != 0))
    {
        buildInfo.mPanIds.SetBothSourceDestination(aMessage.GetBroadcastPanId());
    }
#endif

    if (aMessage.IsSubTypeMle())
    {
        switch (aMessage.GetMleCommand())
        {
        case Mle::kCommandAnnounce:
            aFrame.SetChannel(aMessage.GetChannel());
            aFrame.SetRxChannelAfterTxDone(Get<Mac::Mac>().GetPanChannel());
            buildInfo.mPanIds.SetDestination(Mac::kPanIdBroadcast);
            break;

        case Mle::kCommandDiscoveryRequest:
            buildInfo.mPanIds.SetDestination(aMessage.GetPanId());
            break;

        case Mle::kCommandDiscoveryResponse:
            buildInfo.mPanIds.SetDestination(aMessage.GetPanId());
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
            // Multi-PAN: the source PAN tells the joiner which PAN it
            // is assigned: set per response when one response is sent
            // per PAN, else decided by `SelectPanIdForDiscovery()`.
            if (aMessage.GetDiscoverySrcPanId() != 0)
            {
                buildInfo.mPanIds.SetSource(aMessage.GetDiscoverySrcPanId());
            }
            else
            {
                buildInfo.mPanIds.SetSource(Get<MeshCoP::JoinerRouter>().GetOrAllocateNextPanId());
            }
#endif
            break;

        default:
            break;
        }
    }

    buildInfo.mType  = Mac::Frame::kTypeData;
    buildInfo.mAddrs = aMacAddrs;

    PrepareMacHeaders(aFrame, buildInfo, frameBuilder, &aMessage);

#if OPENTHREAD_FTD

    // Initialize Mesh header
    if (aAddMeshHeader)
    {
        Lowpan::MeshHeader meshHeader;
        uint16_t           maxPayloadLength;

        // Mesh Header frames are forwarded by routers over multiple
        // hops to reach a final destination. The forwarding path can
        // have routers supporting different radio links with varying
        // MTU sizes. Since the originator of the frame does not know the
        // path and the MTU sizes of supported radio links by the routers
        // in the path, we limit the max payload length of a Mesh Header
        // frame to a fixed minimum value (derived from 15.4 radio)
        // ensuring it can be handled by any radio link.
        //
        // Maximum payload length is calculated by subtracting the frame
        // header and footer lengths from the MTU size. The footer
        // length is derived by removing the `aFrame.GetFcsSize()` and
        // then adding the fixed `kMeshHeaderFrameFcsSize` instead
        // (updating the FCS size in the calculation of footer length).

        maxPayloadLength = kMeshHeaderFrameMtu - frameBuilder.GetHeaderLength() -
                           (frameBuilder.GetFooterLength() - aFrame.GetFcsSize() + kMeshHeaderFrameFcsSize);

        frameBuilder.SetMaxLength(Min(maxPayloadLength, frameBuilder.GetMaxLength()));

        meshHeader.Init(aMeshSource, aMeshDest, kMeshHeaderHopsLeft);

        IgnoreError(meshHeader.AppendTo(frameBuilder));
    }

#endif // OPENTHREAD_FTD

    // While performing lowpan compression, the message offset may be
    // changed to skip over the compressed IPv6 headers, we save the
    // original offset and set it back on `aMessage` at the end
    // before returning.

    origMsgOffset = aMessage.GetOffset();

    // Compress IPv6 Header
    if (aMessage.GetOffset() == 0)
    {
        uint16_t       fragHeaderOffset;
        uint16_t       maxFrameLength;
        Mac::Addresses macAddrs;

        // Before performing lowpan header compression, we reduce the
        // max length on `frameBuilder` to reserve bytes for first
        // fragment header. This ensures that lowpan compression will
        // leave room for a first fragment header. After the lowpan
        // header compression is done, we reclaim the reserved bytes
        // by setting the max length back to its original value.

        fragHeaderOffset = frameBuilder.GetLength();
        maxFrameLength   = frameBuilder.GetMaxLength();
        frameBuilder.SetMaxLength(maxFrameLength - sizeof(Lowpan::FragmentHeader::FirstFrag));

        if (aAddMeshHeader)
        {
            macAddrs.mSource.SetShort(aMeshSource);
            macAddrs.mDestination.SetShort(aMeshDest);
        }
        else
        {
            macAddrs = aMacAddrs;
        }

        SuccessOrAssert(Get<Lowpan::Lowpan>().Compress(aMessage, macAddrs, frameBuilder));

        frameBuilder.SetMaxLength(maxFrameLength);

        payloadLength = aMessage.DetermineLengthAfterOffset();

        if (aAddFragHeader || (payloadLength > frameBuilder.GetRemainingLength()))
        {
            Lowpan::FragmentHeader::FirstFrag firstFragHeader;

            if ((!aMessage.IsLinkSecurityEnabled()) && aMessage.IsSubTypeMle())
            {
                // MLE messages that require fragmentation MUST use
                // link-layer security. We enable security and try
                // constructing the frame again.

                aMessage.SetOffset(0);
                aMessage.SetLinkSecurityEnabled(true);
                goto start;
            }

            // Insert Fragment header
            if (aMessage.GetDatagramTag() == 0)
            {
                // Avoid using datagram tag value 0, which indicates the tag has not been set
                if (mFragTag == 0)
                {
                    mFragTag++;
                }

                aMessage.SetDatagramTag(mFragTag++);
            }

            firstFragHeader.Init(aMessage.GetLength(), static_cast<uint16_t>(aMessage.GetDatagramTag()));
            SuccessOrAssert(frameBuilder.Insert(fragHeaderOffset, firstFragHeader));
        }
    }
    else
    {
        Lowpan::FragmentHeader::NextFrag nextFragHeader;

        nextFragHeader.Init(aMessage.GetLength(), static_cast<uint16_t>(aMessage.GetDatagramTag()),
                            aMessage.GetOffset());
        SuccessOrAssert(frameBuilder.Append(nextFragHeader));

        payloadLength = aMessage.DetermineLengthAfterOffset();
    }

    if (payloadLength > frameBuilder.GetRemainingLength())
    {
        payloadLength = (frameBuilder.GetRemainingLength() & ~0x7);
    }

    // Copy IPv6 Payload
    SuccessOrAssert(frameBuilder.AppendBytesFromMessage(aMessage, aMessage.GetOffset(), payloadLength));

    aFrame.FinishPayload(frameBuilder);

    nextOffset = aMessage.GetOffset() + payloadLength;

    if (nextOffset < aMessage.GetLength())
    {
        aFrame.SetFramePending(true);
#if OPENTHREAD_CONFIG_TIME_SYNC_ENABLE
        aMessage.SetTimeSync(false);
#endif
    }

    aMessage.SetOffset(origMsgOffset);

    return nextOffset;
}

Mac::PanId MessageFramer::DeterminePanId(const Mac::Address &aMacDest, PeerScope aScope)
{
    // Determines the PAN to put in a frame sent to `aMacDest`.
    //
    // Without Multi-PAN, this is always the router's own PAN. With
    // Multi-PAN, a valid child uses its own PAN. With `kAnyPeer`, a
    // peer that is not a valid neighbor (a child attaching, a joiner,
    // or a device with a pre-configured dataset) uses the PAN it was
    // seen on, else the PAN being handed out to the next joiner.
    // A broadcast destination always gets the router's own PAN here;
    // the per-PAN broadcast copies are chosen by `MeshForwarder`.

    Mac::PanId panId = Get<Mac::Mac>().GetPanId();

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
    Neighbor   *neighbor   = Get<NeighborTable>().FindNeighbor(aMacDest);
    KeyManager &keyManager = Get<KeyManager>();
    Child      *child;
    Mac::PanId  peerPanId;

    if ((neighbor != nullptr) && neighbor->IsStateValid())
    {
        if (Get<ChildTable>().Contains(*neighbor))
        {
            panId = static_cast<Child *>(neighbor)->GetPanIdOr(panId);
        }

        ExitNow();
    }

    VerifyOrExit(aScope == kAnyPeer);
    VerifyOrExit(aMacDest.IsExtended());

    child = Get<ChildTable>().FindChild(aMacDest.GetExtended(), Child::kInStateAnyExceptInvalid);

    if ((child != nullptr) &&
        (FindPanIdAssignment(keyManager.GetPanIdPool(), keyManager.GetPanIdPoolSize(), child->GetPanId()) != nullptr))
    {
        // A device that is attaching (Parent Response, Child ID
        // Response, ...) is on the PAN of its Parent Request.
        panId = child->GetPanId();
        LogMultiPan("framer: attaching child -> PAN 0x%04x", panId);
    }
    else if (Get<MeshCoP::JoinerRouter>().FindJoinerPan(aMacDest.GetExtended(), panId))
    {
        // A joiner being commissioned (DTLS relay, Joiner Entrust):
        // the PAN its frames were received on, even when it is the
        // router's own PAN (which the MAC peer PAN list never records).
        LogMultiPan("framer: joiner table -> PAN 0x%04x", panId);
    }
    else if (Get<Mac::Mac>().FindPeerPanId(aMacDest.GetExtended(), peerPanId))
    {
        // Pre-configured device or joiner: use the PAN its frames
        // were received on.
        panId = peerPanId;
        LogMultiPan("framer: peer seen on PAN 0x%04x", panId);
    }
    else
    {
        // No PAN context for this peer: a new commissioning joiner.
        panId = Get<MeshCoP::JoinerRouter>().GetOrAllocateNextPanId();
        LogMultiPan("framer: commissioning frame -> PAN 0x%04x", panId);
    }

exit:
#else
    OT_UNUSED_VARIABLE(aMacDest);
    OT_UNUSED_VARIABLE(aScope);
#endif

    return panId;
}

#if OPENTHREAD_FTD

uint16_t MessageFramer::PrepareMeshFrame(Mac::TxFrame &aFrame, Message &aMessage, const Mac::Addresses &aMacAddrs)
{
    Mac::TxFrame::BuildInfo      buildInfo;
    Mac::TxFrame::PayloadBuilder frameBuilder;

    buildInfo.mType          = Mac::Frame::kTypeData;
    buildInfo.mAddrs         = aMacAddrs;
    buildInfo.mSecurityLevel = Mac::Frame::kSecurityEncMic32;
    buildInfo.mKeyIdMode     = Mac::Frame::kKeyIdMode1;

    // A frame with a mesh header goes to a neighbor like any other
    // frame. With Multi-PAN a child that is a full Thread device gets
    // such frames (they are forwarded to it without going through the
    // IPv6 layer), and it can only read a frame sent on its own PAN
    // and secured with the key of that PAN.
    buildInfo.mPanIds.SetBothSourceDestination(DeterminePanId(aMacAddrs.mDestination, kValidNeighborOnly));

    PrepareMacHeaders(aFrame, buildInfo, frameBuilder, &aMessage);

    SuccessOrAssert(frameBuilder.AppendBytesFromMessage(aMessage, 0, aMessage.GetLength()));
    aFrame.FinishPayload(frameBuilder);

    return aMessage.GetLength();
}

#endif // OPENTHREAD_FTD

} // namespace ot
