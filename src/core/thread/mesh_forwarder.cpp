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
 *   This file implements mesh forwarding of IPv6/6LoWPAN messages.
 */

#include "mesh_forwarder.hpp"

#include "instance/instance.hpp"
#include "utils/static_counter.hpp"

namespace ot {

RegisterLogModule("MeshForwarder");

void MeshForwarder::Counters::UpdateOnTxDone(const Message &aMessage, bool aTxSuccess)
{
    if (aMessage.GetType() == Message::kTypeIp6)
    {
        aTxSuccess ? mTxSuccess++ : mTxFailure++;
    }
}

void MeshForwarder::Counters::UpdateOnRx(const Message &aMessage)
{
    if (aMessage.GetType() == Message::kTypeIp6)
    {
        mRxSuccess++;
    }
}

void MeshForwarder::Counters::UpdateOnDrop(const Message &aMessage)
{
    if (aMessage.GetType() == Message::kTypeIp6)
    {
        mRxFailure++;
    }
}

MeshForwarder::MeshForwarder(Instance &aInstance)
    : InstanceLocator(aInstance)
    , mMessageNextOffset(0)
    , mSendMessage(nullptr)
    , mMeshSource()
    , mMeshDest()
    , mAddMeshHeader(false)
    , mEnabled(false)
    , mTxPaused(false)
    , mSendBusy(false)
#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
    , mDelayNextTx(false)
    , mTxDelayTimer(aInstance)
#endif
    , mScheduleTransmissionTask(aInstance)
#if OPENTHREAD_FTD || OPENTHREAD_CONFIG_MAC_CSL_TRANSMITTER_ENABLE
    , mIndirectSender(aInstance)
#endif
    , mDataPollSender(aInstance)
{
#if OPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE
    mTxQueueStats.Clear();
#endif
}

void MeshForwarder::Start(void)
{
    if (!mEnabled)
    {
        Get<Mac::Mac>().SetRxOnWhenIdle(true);
#if OPENTHREAD_FTD
        mIndirectSender.Start();
#endif

        mEnabled = true;
    }
}

void MeshForwarder::Stop(void)
{
    VerifyOrExit(mEnabled);

    mDataPollSender.StopPolling();
    Get<TimeTicker>().UnregisterReceiver(TimeTicker::kMeshForwarder);
    Get<Mle::DiscoverScanner>().Stop();

    mSendQueue.DequeueAndFreeAll();
    mReassemblyList.DequeueAndFreeAll();

#if OPENTHREAD_FTD
    mIndirectSender.Stop();
    mFwdFrameInfoArray.Clear();
#endif

#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
    mTxDelayTimer.Stop();
    mDelayNextTx = false;
#endif

    mEnabled     = false;
    mSendMessage = nullptr;
    Get<Mac::Mac>().SetRxOnWhenIdle(false);

exit:
    return;
}

void MeshForwarder::SendMessage(OwnedPtr<Message> aMessagePtr)
{
    Message &message = *aMessagePtr.Release();

    message.SetOffset(0);
    message.SetDatagramTag(0);
    message.SetTimestampToNow();

    mSendQueue.Enqueue(message);

#if OPENTHREAD_FTD
    if (Get<Mle::Mle>().IsFullThreadDevice())
    {
        DetermineDirectOrIndirectTx(message);
    }
    else
#endif
    {
        message.SetDirectTransmission();
    }

#if (OPENTHREAD_CONFIG_MAX_FRAMES_IN_DIRECT_TX_QUEUE > 0)
    ApplyDirectTxQueueLimit(message);
#endif

    if (message.IsDirectTransmission())
    {
        mScheduleTransmissionTask.Post();
        ExitNow();
    }

    RemoveMessageIfNoPendingTx(message);

exit:
    return;
}

void MeshForwarder::ResumeMessageTransmissions(void)
{
    if (mTxPaused)
    {
        mTxPaused = false;
        mScheduleTransmissionTask.Post();
    }
}

#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
void MeshForwarder::HandleTxDelayTimer(void)
{
    mDelayNextTx = false;
    mScheduleTransmissionTask.Post();
    LogDebg("Tx delay timer expired");
}
#endif

#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE

Error MeshForwarder::UpdateEcnOrDrop(Message &aMessage, bool aPreparingToSend)
{
    // This method performs delay-aware active queue management for
    // direct message transmission. It parses the IPv6 header from
    // `aMessage` to determine if message is  ECN-capable. This is
    // then used along with the message's time-in-queue to decide
    // whether to keep the message as is, change the ECN field to
    // mark congestion, or drop the message. If the message is to be
    // dropped, this method clears the direct tx flag on `aMessage`
    // and removes it from the send queue (if no pending indirect tx)
    // and returns `kErrorDrop`. This method returns `kErrorNone`
    // when the message is kept as is or ECN field is updated.

    Error    error         = kErrorNone;
    uint32_t timeInQueue   = TimerMilli::GetNow() - aMessage.GetTimestamp();
    bool     shouldMarkEcn = (timeInQueue >= kTimeInQueueMarkEcn);
    bool     isEcnCapable  = false;

    VerifyOrExit(aMessage.IsDirectTransmission() && (aMessage.GetOffset() == 0));

    if (aMessage.GetType() == Message::kTypeIp6)
    {
        Ip6::Header ip6Header;

        IgnoreError(aMessage.Read(0, ip6Header));

        VerifyOrExit(!Get<ThreadNetif>().HasUnicastAddress(ip6Header.GetSource()));

        isEcnCapable = (ip6Header.GetEcn() != Ip6::kEcnNotCapable);

        if ((shouldMarkEcn && !isEcnCapable) || (timeInQueue >= kTimeInQueueDropMsg))
        {
            ExitNow(error = kErrorDrop);
        }

        if (shouldMarkEcn)
        {
            switch (ip6Header.GetEcn())
            {
            case Ip6::kEcnCapable0:
            case Ip6::kEcnCapable1:
                ip6Header.SetEcn(Ip6::kEcnMarked);
                aMessage.Write(0, ip6Header);
                LogMessage(kMessageMarkEcn, aMessage);
                break;

            case Ip6::kEcnMarked:
            case Ip6::kEcnNotCapable:
                break;
            }
        }
    }
#if OPENTHREAD_FTD
    else if (aMessage.GetType() == Message::kType6lowpan)
    {
        uint16_t               headerLength = 0;
        uint16_t               offset;
        bool                   hasFragmentHeader = false;
        Lowpan::FragmentHeader fragmentHeader;
        Lowpan::MeshHeader     meshHeader;

        IgnoreError(meshHeader.ParseFrom(aMessage, headerLength));

        offset = headerLength;

        if (fragmentHeader.ParseFrom(aMessage, offset, headerLength) == kErrorNone)
        {
            hasFragmentHeader = true;
            offset += headerLength;
        }

        if (!hasFragmentHeader || (fragmentHeader.GetDatagramOffset() == 0))
        {
            Ip6::Ecn ecn = Lowpan::Lowpan::DecompressEcn(aMessage, offset);

            isEcnCapable = (ecn != Ip6::kEcnNotCapable);

            if ((shouldMarkEcn && !isEcnCapable) || (timeInQueue >= kTimeInQueueDropMsg))
            {
                FwdFrameInfo *entry = FindFwdFrameInfoEntry(meshHeader.GetSource(), fragmentHeader.GetDatagramTag());

                if (entry != nullptr)
                {
                    entry->MarkToDrop();
                    entry->ResetLifetime();
                }

                ExitNow(error = kErrorDrop);
            }

            if (shouldMarkEcn)
            {
                switch (ecn)
                {
                case Ip6::kEcnCapable0:
                case Ip6::kEcnCapable1:
                    Lowpan::Lowpan::MarkCompressedEcn(aMessage, offset);
                    LogMessage(kMessageMarkEcn, aMessage);
                    break;

                case Ip6::kEcnMarked:
                case Ip6::kEcnNotCapable:
                    break;
                }
            }
        }
        else if (hasFragmentHeader)
        {
            FwdFrameInfo *entry = FindFwdFrameInfoEntry(meshHeader.GetSource(), fragmentHeader.GetDatagramTag());

            VerifyOrExit(entry != nullptr);

            if (entry->ShouldDrop())
            {
                error = kErrorDrop;
            }

            // We can remove the entry if it is the last fragment and
            // only if the message is being prepared to be sent out.
            if (aPreparingToSend && (fragmentHeader.GetDatagramOffset() + aMessage.GetLength() - offset >=
                                     fragmentHeader.GetDatagramSize()))
            {
                mFwdFrameInfoArray.Remove(*entry);
            }
        }
    }
#else
    OT_UNUSED_VARIABLE(aPreparingToSend);
#endif // OPENTHREAD_FTD

exit:
    if (error == kErrorDrop)
    {
#if OPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE
        mTxQueueStats.UpdateFor(aMessage);
#endif
        LogMessage(kMessageQueueMgmtDrop, aMessage);
        FinalizeMessageDirectTx(aMessage, kErrorDrop);
        RemoveMessageIfNoPendingTx(aMessage);
    }

    return error;
}

Error MeshForwarder::RemoveAgedMessages(void)
{
    // This method goes through all messages in the send queue and
    // removes all aged messages determined based on the delay-aware
    // active queue management rules. It may also mark ECN on some
    // messages. It returns `kErrorNone` if at least one message was
    // removed, or `kErrorNotFound` if none was removed.

    Error    error = kErrorNotFound;
    Message *nextMessage;

    for (Message *message = mSendQueue.GetHead(); message != nullptr; message = nextMessage)
    {
        nextMessage = message->GetNext();

        // Exclude the current message being sent `mSendMessage`.
        if ((message == mSendMessage) || !message->IsDirectTransmission() || message->GetDoNotEvict())
        {
            continue;
        }

        if (UpdateEcnOrDrop(*message, /* aPreparingToSend */ false) == kErrorDrop)
        {
            error = kErrorNone;
        }
    }

    return error;
}

#endif // OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE

#if (OPENTHREAD_CONFIG_MAX_FRAMES_IN_DIRECT_TX_QUEUE > 0)

bool MeshForwarder::IsDirectTxQueueOverMaxFrameThreshold(void) const
{
    uint16_t frameCount = 0;

    for (const Message &message : mSendQueue)
    {
        if (!message.IsDirectTransmission() || (&message == mSendMessage))
        {
            continue;
        }

        switch (message.GetType())
        {
        case Message::kTypeIp6:
        {
            // If it is an IPv6 message, we estimate the number of
            // fragment frames assuming typical header sizes and lowpan
            // compression. Since this estimate is only used for queue
            // management, we lean towards an under estimate in sense
            // that we may allow few more frames in the tx queue over
            // threshold in some rare cases.
            //
            // The constants below are derived as follows: Typical MAC
            // header (15 bytes) and MAC footer (6 bytes) leave 106
            // bytes for MAC payload. Next fragment header is 5 bytes
            // leaving 96 for next fragment payload. Lowpan compression
            // on average compresses 40 bytes IPv6 header into about 19
            // bytes leaving 87 bytes for the IPv6 payload, so the first
            // fragment can fit 87 + 40 = 127 bytes.

            static constexpr uint16_t kFirstFragmentMaxLength = 127;
            static constexpr uint16_t kNextFragmentSize       = 96;

            uint16_t length = message.GetLength();

            frameCount++;

            if (length > kFirstFragmentMaxLength)
            {
                frameCount += (length - kFirstFragmentMaxLength) / kNextFragmentSize;
            }

            break;
        }

        case Message::kType6lowpan:
        case Message::kTypeMacEmptyData:
            frameCount++;
            break;

        case Message::kTypeSupervision:
        default:
            break;
        }
    }

    return (frameCount > OPENTHREAD_CONFIG_MAX_FRAMES_IN_DIRECT_TX_QUEUE);
}

void MeshForwarder::ApplyDirectTxQueueLimit(Message &aMessage)
{
    Error error;
    bool  originalEvictFlag;

    VerifyOrExit(aMessage.IsDirectTransmission());
    VerifyOrExit(IsDirectTxQueueOverMaxFrameThreshold());

    originalEvictFlag = aMessage.GetDoNotEvict();

    do
    {
        // We mark the "do not evict" flag on the new `aMessage` so
        // that it will not be removed from `RemoveAgedMessages()`.
        // This protects against the unlikely case where the newly
        // queued `aMessage` may already be aged due to execution
        // being interrupted for a long time between the queuing of
        // the message and the `ApplyDirectTxQueueLimit()` call. We
        // do not want the message to be potentially removed and
        // freed twice.

        aMessage.SetDoNotEvict(true);
        error = EvictMessage(aMessage.GetPriority(), kEvictReasonDirectTxQueueAtLimit);
        aMessage.SetDoNotEvict(originalEvictFlag);

        if (error == kErrorNone)
        {
            VerifyOrExit(IsDirectTxQueueOverMaxFrameThreshold());
        }

    } while (error == kErrorNone);

    LogMessage(kMessageFullQueueDrop, aMessage);
    FinalizeMessageDirectTx(aMessage, kErrorDrop);

exit:
    return;
}

#endif // (OPENTHREAD_CONFIG_MAX_FRAMES_IN_DIRECT_TX_QUEUE > 0)

#if OPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE
const uint32_t *MeshForwarder::TxQueueStats::GetHistogram(uint16_t &aNumBins, uint32_t &aBinInterval) const
{
    aNumBins     = kNumHistBins;
    aBinInterval = kHistBinInterval;
    return mHistogram;
}

void MeshForwarder::TxQueueStats::UpdateFor(const Message &aMessage)
{
    uint32_t timeInQueue = TimerMilli::GetNow() - aMessage.GetTimestamp();

    mHistogram[Min<uint32_t>(timeInQueue / kHistBinInterval, kNumHistBins - 1)]++;
    mMaxInterval = Max(mMaxInterval, timeInQueue);
}
#endif

void MeshForwarder::ScheduleTransmissionTask(void)
{
    VerifyOrExit(!mSendBusy && !mTxPaused);

#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
    VerifyOrExit(!mDelayNextTx);
#endif

    mSendMessage = PrepareNextDirectTransmission();
    VerifyOrExit(mSendMessage != nullptr);

    if (mSendMessage->GetOffset() == 0)
    {
        mSendMessage->SetTxSuccess(true);
    }

    Get<Mac::Mac>().RequestDirectFrameTransmission();

exit:
    return;
}

Message *MeshForwarder::PrepareNextDirectTransmission(void)
{
    Message *curMessage, *nextMessage;
    Error    error = kErrorNone;

    for (curMessage = mSendQueue.GetHead(); curMessage; curMessage = nextMessage)
    {
        // We set the `nextMessage` here but it can be updated again
        // after the `switch(message.GetType())` since it may be
        // evicted during message processing (e.g., from the call to
        // `UpdateIp6Route()` due to Address Solicit).

        nextMessage = curMessage->GetNext();

        if (!curMessage->IsDirectTransmission() || curMessage->IsResolvingAddress())
        {
            continue;
        }

#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
        if (UpdateEcnOrDrop(*curMessage, /* aPreparingToSend */ true) == kErrorDrop)
        {
            continue;
        }
#endif
        curMessage->SetDoNotEvict(true);

        switch (curMessage->GetType())
        {
        case Message::kTypeIp6:
            error = UpdateIp6Route(*curMessage);
            break;

#if OPENTHREAD_FTD

        case Message::kType6lowpan:
            error = UpdateMeshRoute(*curMessage);
            break;

#endif

#if OPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE
        case Message::kTypeMacEmptyData:
            error = kErrorNone;
            break;
#endif

        default:
            error = kErrorDrop;
            break;
        }

        curMessage->SetDoNotEvict(false);

        // the next message may have been evicted during processing (e.g. due to Address Solicit)
        nextMessage = curMessage->GetNext();

        switch (error)
        {
        case kErrorNone:
            if (!curMessage->IsDirectTransmission())
            {
                // Skip if message is no longer marked for direct transmission.
                // For example, `UpdateIp6Route()` may determine the destination
                // is an ALOC associated with an SED child of this device and
                // mark it for indirect tx to the SED child.
                continue;
            }

#if OPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE
            mTxQueueStats.UpdateFor(*curMessage);
#endif
            ExitNow();

#if OPENTHREAD_FTD
        case kErrorAddressQuery:
            curMessage->SetResolvingAddress(true);
            continue;
#endif

        default:
#if OPENTHREAD_CONFIG_TX_QUEUE_STATISTICS_ENABLE
            mTxQueueStats.UpdateFor(*curMessage);
#endif
            LogMessage(kMessageDrop, *curMessage, error);
            FinalizeMessageDirectTx(*curMessage, error);
            RemoveMessageIfNoPendingTx(*curMessage);
            continue;
        }
    }

exit:
    return curMessage;
}

Error MeshForwarder::UpdateIp6Route(Message &aMessage)
{
    Error       error = kErrorNone;
    Ip6::Header ip6Header;

    mAddMeshHeader = false;

    if (aMessage.GetSubType() == Message::kSubTypeJoinerEntrust)
    {
        VerifyOrExit(Get<KeyManager>().IsKekSet(), error = kErrorDrop);
    }

    IgnoreError(aMessage.Read(0, ip6Header));

    VerifyOrExit(!ip6Header.GetSource().IsMulticast(), error = kErrorDrop);

    Get<MessageFramer>().DetermineMacSourceAddress(ip6Header.GetSource(), mMacAddrs);

    if (Get<Mle::Mle>().IsDisabled() || Get<Mle::Mle>().IsDetached())
    {
        if (ip6Header.GetDestination().IsLinkLocalMulticast())
        {
            mMacAddrs.mDestination.SetShort(Mac::kShortAddrBroadcast);
        }
        else if (ip6Header.GetDestination().IsLinkLocalUnicast())
        {
            mMacAddrs.mDestination.SetExtendedFromIid(ip6Header.GetDestination().GetIid());
        }
        else
        {
            error = kErrorDrop;
        }

        ExitNow();
    }

    if (ip6Header.GetDestination().IsMulticast())
    {
        // With the exception of MLE multicasts and any other message
        // with link security disabled, an End Device transmits
        // multicasts, as IEEE 802.15.4 unicasts to its parent.

        if (Get<Mle::Mle>().IsChild() && aMessage.IsLinkSecurityEnabled() && !aMessage.IsSubTypeMle())
        {
            mMacAddrs.mDestination.SetShort(Get<Mle::Mle>().GetParentRloc16());
        }
        else
        {
            mMacAddrs.mDestination.SetShort(Mac::kShortAddrBroadcast);
        }
    }
    else if (ip6Header.GetDestination().IsLinkLocalUnicast())
    {
        mMacAddrs.mDestination.SetExtendedFromIid(ip6Header.GetDestination().GetIid());
    }
#if OPENTHREAD_FTD
    else if (Get<Mle::Mle>().IsFullThreadDevice())
    {
        error = UpdateIp6RouteFtd(ip6Header, aMessage);
    }
#endif
    else
    {
        mMacAddrs.mDestination.SetShort(Get<Mle::Mle>().GetParentRloc16());
    }

exit:
    return error;
}

bool MeshForwarder::GetRxOnWhenIdle(void) const { return Get<Mac::Mac>().GetRxOnWhenIdle(); }

void MeshForwarder::SetRxOnWhenIdle(bool aRxOnWhenIdle)
{
    Get<Mac::Mac>().SetRxOnWhenIdle(aRxOnWhenIdle);

    if (aRxOnWhenIdle)
    {
        mDataPollSender.StopPolling();
        Get<SupervisionListener>().Stop();
    }
    else
    {
        mDataPollSender.StartPolling();
        Get<SupervisionListener>().Start();
    }
}

Mac::TxFrame *MeshForwarder::PrepareFrame(Mac::TxFrames &aTxFrames)
{
    Mac::TxFrame *frame         = nullptr;
    bool          addFragHeader = false;

    VerifyOrExit(mEnabled && (mSendMessage != nullptr));

#if OPENTHREAD_CONFIG_MULTI_RADIO
    frame = &Get<RadioSelector>().SelectRadio(*mSendMessage, mMacAddrs.mDestination, aTxFrames);

    // If multi-radio link is supported, when sending frame with link
    // security enabled, Fragment Header is always included (even if
    // the message is small and does not require 6LoWPAN fragmentation).
    // This allows the Fragment Header's tag to be used to detect and
    // suppress duplicate received frames over different radio links.

    if (mSendMessage->IsLinkSecurityEnabled())
    {
        addFragHeader = true;
    }
#else
    frame = &aTxFrames.GetTxFrame();
#endif

    mSendBusy = true;

    switch (mSendMessage->GetType())
    {
    case Message::kTypeIp6:
        if (mSendMessage->IsMleCommand(Mle::kCommandDiscoveryRequest))
        {
            frame = Get<Mle::DiscoverScanner>().PrepareDiscoveryRequestFrame(*frame);
            VerifyOrExit(frame != nullptr);
        }
#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
        else if (Get<Mac::Mac>().IsCslEnabled() && mSendMessage->IsSubTypeMle())
        {
            mSendMessage->SetLinkSecurityEnabled(true);
        }
#endif
        if ((mSendMessage->GetSubType() == Message::kSubTypeJoinerEntrust) && !Get<KeyManager>().IsKekSet())
        {
            mMessageNextOffset = mSendMessage->GetLength();
            ExitNow(frame = nullptr);
        }

        mMessageNextOffset = Get<MessageFramer>().PrepareFrame(*frame, *mSendMessage, mMacAddrs, mAddMeshHeader,
                                                               mMeshSource, mMeshDest, addFragHeader);

        if (mSendMessage->IsMleCommand(Mle::kCommandChildIdRequest) && mSendMessage->IsLinkSecurityEnabled())
        {
            LogNote("Child ID Request requires fragmentation, aborting tx");
            mMessageNextOffset = mSendMessage->GetLength();
            ExitNow(frame = nullptr);
        }
        break;

#if OPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE
    case Message::kTypeMacEmptyData:
    {
        Mac::Address macDestAddr;

        macDestAddr.SetShort(Get<Mle::Mle>().GetParent().GetRloc16());
        Get<MessageFramer>().PrepareEmptyFrame(*frame, macDestAddr, /* aAckRequest */ true);
    }
    break;
#endif

#if OPENTHREAD_FTD

    case Message::kType6lowpan:
        mMessageNextOffset = Get<MessageFramer>().PrepareMeshFrame(*frame, *mSendMessage, mMacAddrs);
        break;

    case Message::kTypeSupervision:
        // A direct supervision message is possible in the case where
        // a sleepy child switches its mode (becomes non-sleepy) while
        // there is a pending indirect supervision message in the send
        // queue for it. The message would be then converted to a
        // direct tx.

        OT_FALL_THROUGH;
#endif

    default:
        mMessageNextOffset = mSendMessage->GetLength();
        ExitNow(frame = nullptr);
    }

    frame->SetIsARetransmission(false);

exit:
    return frame;
}

Neighbor *MeshForwarder::UpdateNeighborOnFrameTxDone(Mac::TxFrame::ParseInfo &aFrameInfo,
                                                     Error                    aError,
                                                     const Mac::Address      &aMacDest,
                                                     bool                     aIsDataPoll)
{
    OT_UNUSED_VARIABLE(aIsDataPoll);

    Neighbor *neighbor  = nullptr;
    uint8_t   failLimit = kFailedRouterTransmissions;

    VerifyOrExit(mEnabled);

    neighbor = Get<NeighborTable>().FindNeighbor(aMacDest);
    VerifyOrExit(neighbor != nullptr);

    VerifyOrExit(aFrameInfo.mIsAckRequest);

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    // TREL radio link uses deferred ack model. We ignore
    // `SendDone` event from `Mac` layer with success status and
    // wait for deferred ack callback instead.
#if OPENTHREAD_CONFIG_MULTI_RADIO
    if (aFrameInfo.GetTxFrame()->GetRadioType() == Radio::kTypeTrel)
#endif
    {
        VerifyOrExit(aError != kErrorNone);
    }
#endif // OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE

#if OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE
    if (aFrameInfo.Has<Mac::CslIe>() && aIsDataPoll)
    {
        failLimit = kFailedCslDataPollTransmissions;
    }
#endif

    UpdateNeighborLinkFailures(*neighbor, aError, /* aAllowNeighborRemove */ true, failLimit);

exit:
    return neighbor;
}

void MeshForwarder::UpdateNeighborLinkFailures(Neighbor &aNeighbor,
                                               Error     aError,
                                               bool      aAllowNeighborRemove,
                                               uint8_t   aFailLimit)
{
    // Update neighbor `LinkFailures` counter on ack error.

    if (aError == kErrorNone)
    {
        aNeighbor.ResetLinkFailures();
    }
    else if (aError == kErrorNoAck)
    {
        aNeighbor.IncrementLinkFailures();

        if (aAllowNeighborRemove && (Mle::IsRouterRloc16(aNeighbor.GetRloc16())) &&
            (aNeighbor.GetLinkFailures() >= aFailLimit))
        {
#if OPENTHREAD_FTD
            Get<Mle::Mle>().RemoveRouterLink(static_cast<Router &>(aNeighbor));
#else
            IgnoreError(Get<Mle::Mle>().BecomeDetached());
#endif
        }
    }
}

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
void MeshForwarder::HandleDeferredAck(Neighbor &aNeighbor, Error aError)
{
    bool allowNeighborRemove = true;

    VerifyOrExit(mEnabled);

    if (aError == kErrorNoAck)
    {
        LogInfo("Deferred ack timeout on trel for neighbor %s rloc16:0x%04x",
                aNeighbor.GetExtAddress().ToString().AsCString(), aNeighbor.GetRloc16());
    }

#if OPENTHREAD_CONFIG_MULTI_RADIO
    // In multi radio mode, `RadioSelector` will update the neighbor's
    // link failure counter and removes the neighbor if required.
    Get<RadioSelector>().UpdateOnDeferredAck(aNeighbor, aError, allowNeighborRemove);
#else
    UpdateNeighborLinkFailures(aNeighbor, aError, allowNeighborRemove, kFailedRouterTransmissions);
#endif

exit:
    return;
}
#endif // #if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE

void MeshForwarder::HandleFrameTxDone(Mac::TxFrame::ParseInfo &aFrameInfo, Error aError)
{
    Neighbor *neighbor = nullptr;

    OT_ASSERT((aError == kErrorNone) || (aError == kErrorChannelAccessFailure) || (aError == kErrorAbort) ||
              (aError == kErrorNoAck));

    mSendBusy = false;

    VerifyOrExit(mEnabled);

#if OPENTHREAD_FTD && OPENTHREAD_CONFIG_MAC_COLLISION_AVOIDANCE_DELAY_ENABLE
    if (mDelayNextTx && (aError == kErrorNone))
    {
        mTxDelayTimer.Start(kTxDelayInterval);
        LogDebg("Start tx delay timer for %lu msec", ToUlong(kTxDelayInterval));
    }
    else
    {
        mDelayNextTx = false;
    }
#endif

    if (!aFrameInfo.GetTxFrame()->IsEmpty())
    {
        neighbor =
            UpdateNeighborOnFrameTxDone(aFrameInfo, aError, aFrameInfo.mAddrs.mDestination, /* aIsDataPoll */ false);
    }

    UpdateSendMessage(aError, aFrameInfo.mAddrs.mDestination, neighbor);

exit:
    return;
}

void MeshForwarder::UpdateSendMessage(Error aFrameTxError, Mac::Address &aMacDest, Neighbor *aNeighbor)
{
    Error txError = aFrameTxError;

    VerifyOrExit(mSendMessage != nullptr);

    OT_ASSERT(mSendMessage->IsDirectTransmission());

    if (aFrameTxError != kErrorNone)
    {
        // If the transmission of any fragment frame fails,
        // the overall message transmission is considered
        // as failed

        mSendMessage->SetTxSuccess(false);

#if OPENTHREAD_CONFIG_DROP_MESSAGE_ON_FRAGMENT_TX_FAILURE

        // We set the NextOffset to end of message to avoid sending
        // any remaining fragments in the message.

        mMessageNextOffset = mSendMessage->GetLength();
#endif
    }

    if (mMessageNextOffset < mSendMessage->GetLength())
    {
        mSendMessage->SetOffset(mMessageNextOffset);
        ExitNow();
    }

    txError = aFrameTxError;

    if (aNeighbor != nullptr)
    {
        aNeighbor->GetLinkInfo().AddMessageTxStatus(mSendMessage->GetTxSuccess());
    }

#if !OPENTHREAD_CONFIG_DROP_MESSAGE_ON_FRAGMENT_TX_FAILURE

    // When `CONFIG_DROP_MESSAGE_ON_FRAGMENT_TX_FAILURE` is
    // disabled, all fragment frames of a larger message are
    // sent even if the transmission of an earlier fragment fail.
    // Note that `GetTxSuccess() tracks the tx success of the
    // entire message, while `aFrameTxError` represents the error
    // status of the last fragment frame transmission.

    if (!mSendMessage->GetTxSuccess() && (txError == kErrorNone))
    {
        txError = kErrorFailed;
    }
#endif

#if OPENTHREAD_CONFIG_HISTORY_TRACKER_ENABLE
    Get<HistoryTracker::Local>().RecordTxMessage(*mSendMessage, aMacDest, mSendMessage->GetTxSuccess());
#endif

    LogMessage(kMessageTransmit, *mSendMessage, txError, &aMacDest);
    FinalizeMessageDirectTx(*mSendMessage, txError);
    RemoveMessageIfNoPendingTx(*mSendMessage);

exit:
    mScheduleTransmissionTask.Post();
}

void MeshForwarder::FinalizeMessageDirectTx(Message &aMessage, Error aError)
{
    // Finalizes the direct transmission of `aMessage`. This can be
    // triggered by successful delivery (all fragments reaching the
    // destination), failure of any fragment, queue management
    // dropping the message, or eviction of message to accommodate
    // higher priority messages.

    VerifyOrExit(aMessage.IsDirectTransmission());

    aMessage.ClearDirectTransmission();
    aMessage.SetOffset(0);

    if (aError != kErrorNone)
    {
        aMessage.SetTxSuccess(false);
    }

    mCounters.UpdateOnTxDone(aMessage, aMessage.GetTxSuccess());

    aMessage.InvokeTxCallback(aError);

exit:
    return;
}

void MeshForwarder::FinalizeAndRemoveMessage(Message &aMessage, Error aError, MessageAction aAction)
{
    LogMessage(aAction, aMessage, aError);

#if OPENTHREAD_FTD
    FinalizeMessageIndirectTxs(aMessage);
#endif

    FinalizeMessageDirectTx(aMessage, aError);
    RemoveMessageIfNoPendingTx(aMessage);
}

bool MeshForwarder::RemoveMessageIfNoPendingTx(Message &aMessage)
{
    bool didRemove = false;

#if OPENTHREAD_FTD
    VerifyOrExit(!aMessage.IsDirectTransmission() && !aMessage.IsIndirectTransmission());
#else
    VerifyOrExit(!aMessage.IsDirectTransmission());
#endif

    if (mSendMessage == &aMessage)
    {
        mSendMessage       = nullptr;
        mMessageNextOffset = 0;
    }

    mSendQueue.DequeueAndFree(aMessage);
    didRemove = true;

exit:
    return didRemove;
}

Error MeshForwarder::RxInfo::ParseIp6Headers(void)
{
    Error error = kErrorNone;

    VerifyOrExit(!mParsedIp6Headers);
    SuccessOrExit(error = mIp6Headers.DecompressFrom(mFrameData, mMacAddrs, GetInstance()));
    mParsedIp6Headers = true;

exit:
    return error;
}

void MeshForwarder::HandleReceivedFrame(Mac::RxFrame::ParseInfo &aFrameInfo)
{
    Error  error = kErrorNone;
    RxInfo rxInfo(GetInstance());

    VerifyOrExit(mEnabled, error = kErrorInvalidState);

    rxInfo.mFrameData = aFrameInfo.mPayload;
    rxInfo.mMacAddrs  = aFrameInfo.mAddrs;

    rxInfo.mLinkInfo.SetFrom(aFrameInfo);

    Get<SupervisionListener>().UpdateOnReceive(rxInfo.mMacAddrs.mSource, rxInfo.IsLinkSecurityEnabled());

    if (Lowpan::MeshHeader::IsMeshHeader(rxInfo.mFrameData))
    {
#if OPENTHREAD_FTD
        HandleMesh(rxInfo);
#endif
    }
    else if (Lowpan::FragmentHeader::IsFragmentHeader(rxInfo.mFrameData))
    {
        HandleFragment(rxInfo);
    }
    else if (Lowpan::Lowpan::IsLowpanHc(rxInfo.mFrameData))
    {
        HandleLowpanHc(rxInfo);
    }
    else
    {
        VerifyOrExit(rxInfo.mFrameData.GetLength() == 0, error = kErrorNotLowpanDataFrame);

        LogFrame("Received empty payload frame", aFrameInfo, kErrorNone);
    }

exit:

    if (error != kErrorNone)
    {
        LogFrame("Dropping rx frame", aFrameInfo, error);
    }
}

void MeshForwarder::HandleFragment(RxInfo &aRxInfo)
{
    Error                  error = kErrorNone;
    Lowpan::FragmentHeader fragmentHeader;
    Message               *message = nullptr;

    SuccessOrExit(error = fragmentHeader.ParseFrom(aRxInfo.mFrameData));

#if OPENTHREAD_CONFIG_MULTI_RADIO

    if (aRxInfo.IsLinkSecurityEnabled())
    {
        Neighbor *neighbor =
            Get<NeighborTable>().FindNeighbor(aRxInfo.GetSrcAddr(), Neighbor::kInStateAnyExceptInvalid);

        if ((neighbor != nullptr) && (fragmentHeader.GetDatagramOffset() == 0))
        {
            uint16_t tag = fragmentHeader.GetDatagramTag();

            if (neighbor->IsLastRxFragmentTagSet())
            {
                VerifyOrExit(!neighbor->IsLastRxFragmentTagAfter(tag), error = kErrorDuplicated);
            }

            neighbor->SetLastRxFragmentTag(tag);
        }

        // Duplication suppression for a "next fragment" is handled
        // by the code below where the datagram offset is
        // checked against the offset of the corresponding message
        // (same datagram tag and size) in Reassembly List. Note
        // that if there is no matching message in the Reassembly
        // List (e.g., in case the message is already fully
        // assembled) the received "next fragment" frame would be
        // dropped.
    }

#endif // OPENTHREAD_CONFIG_MULTI_RADIO

    if (fragmentHeader.GetDatagramOffset() == 0)
    {
        uint16_t datagramSize = fragmentHeader.GetDatagramSize();

#if OPENTHREAD_FTD
        UpdateEidRlocCacheAndStaleChild(aRxInfo);
#endif

        SuccessOrExit(error = FrameToMessage(aRxInfo, datagramSize, message));

        VerifyOrExit(datagramSize >= message->GetLength(), error = kErrorParse);
        SuccessOrExit(error = message->SetLength(datagramSize));

        message->SetDatagramTag(fragmentHeader.GetDatagramTag());
        message->SetTimestampToNow();
        message->UpdateLinkInfoFrom(aRxInfo.mLinkInfo);

        SuccessOrExit(error = Get<Ip6::Filter>().Apply(*message));

#if OPENTHREAD_FTD
        CheckReachabilityToSendIcmpError(*message, aRxInfo.mMacAddrs);
#endif

        // Allow re-assembly of only one message at a time on a SED by clearing
        // any remaining fragments in reassembly list upon receiving of a new
        // (secure) first fragment.

        if (!GetRxOnWhenIdle() && message->IsLinkSecurityEnabled())
        {
            ClearReassemblyList();
        }

        mReassemblyList.Enqueue(*message);

        Get<TimeTicker>().RegisterReceiver(TimeTicker::kMeshForwarder);
    }
    else // Received frame is a "next fragment".
    {
        for (Message &msg : mReassemblyList)
        {
            // Security Check: only consider reassembly buffers that had the same Security Enabled setting.
            if (msg.GetLength() == fragmentHeader.GetDatagramSize() &&
                msg.GetDatagramTag() == fragmentHeader.GetDatagramTag() &&
                msg.GetOffset() == fragmentHeader.GetDatagramOffset() &&
                msg.GetOffset() + aRxInfo.mFrameData.GetLength() <= fragmentHeader.GetDatagramSize() &&
                msg.IsLinkSecurityEnabled() == aRxInfo.IsLinkSecurityEnabled()
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
                // Multi-PAN: a next fragment only joins a datagram
                // whose first fragment came on the same PAN.
                && ((Get<KeyManager>().GetPanIdCount() == 0) || (msg.GetPanId() == aRxInfo.mLinkInfo.mPanId))
#endif
            )
            {
                message = &msg;
                break;
            }
        }

        // For a sleepy-end-device, if we receive a new (secure) next fragment
        // with a non-matching fragmentation offset or tag, it indicates that
        // we have either missed a fragment, or the parent has moved to a new
        // message with a new tag. In either case, we can safely clear any
        // remaining fragments stored in the reassembly list.

        if (!GetRxOnWhenIdle() && (message == nullptr) && aRxInfo.IsLinkSecurityEnabled())
        {
            ClearReassemblyList();
        }

        VerifyOrExit(message != nullptr, error = kErrorDrop);

        message->WriteData(message->GetOffset(), aRxInfo.mFrameData);
        message->MoveOffset(aRxInfo.mFrameData.GetLength());
        message->AddRss(aRxInfo.mLinkInfo.GetRss());
        message->AddLqi(aRxInfo.mLinkInfo.GetLqi());
        message->SetTimestampToNow();
    }

exit:

    if (error == kErrorNone)
    {
        if (message->DetermineLengthAfterOffset() == 0)
        {
            mReassemblyList.Dequeue(*message);
            IgnoreError(HandleDatagram(*message, aRxInfo.GetSrcAddr()));
        }
    }
    else
    {
        LogFragmentFrameDrop(error, aRxInfo, fragmentHeader);
        FreeMessage(message);
    }
}

void MeshForwarder::ClearReassemblyList(void)
{
    for (Message &message : mReassemblyList)
    {
        LogMessage(kMessageReassemblyDrop, message, kErrorNoFrameReceived);
        mCounters.UpdateOnDrop(message);
        mReassemblyList.DequeueAndFree(message);
    }
}

Error MeshForwarder::RemoveUnsecureReassemblyMessage(EvictReason aEvictReason)
{
    Error error = kErrorNotFound;

    VerifyOrExit(aEvictReason == kEvictReasonNoMessageBuffer);

    for (Message &message : mReassemblyList)
    {
        if (!message.IsLinkSecurityEnabled())
        {
            LogMessage(kMessageReassemblyDrop, message, kErrorNoBufs);
            mCounters.UpdateOnDrop(message);
            mReassemblyList.DequeueAndFree(message);
            ExitNow(error = kErrorNone);
        }
    }

exit:
    return error;
}

void MeshForwarder::HandleTimeTick(void)
{
    bool continueRxingTicks = false;

#if OPENTHREAD_FTD
    continueRxingTicks = UpdateFwdFrameInfoArrayOnTimeTick();
#endif

    continueRxingTicks = UpdateReassemblyList() || continueRxingTicks;

    if (!continueRxingTicks)
    {
        Get<TimeTicker>().UnregisterReceiver(TimeTicker::kMeshForwarder);
    }
}

bool MeshForwarder::UpdateReassemblyList(void)
{
    TimeMilli now = TimerMilli::GetNow();

    for (Message &message : mReassemblyList)
    {
        if (now - message.GetTimestamp() >= TimeMilli::SecToMsec(kReassemblyTimeout))
        {
            LogMessage(kMessageReassemblyDrop, message, kErrorReassemblyTimeout);
            mCounters.UpdateOnDrop(message);
            mReassemblyList.DequeueAndFree(message);
        }
    }

    return mReassemblyList.GetHead() != nullptr;
}

Error MeshForwarder::FrameToMessage(RxInfo &aRxInfo, uint16_t aDatagramSize, Message *&aMessage)
{
    Error             error     = kErrorNone;
    FrameData         frameData = aRxInfo.mFrameData;
    Message::Priority priority;

    SuccessOrExit(error = GetFramePriority(aRxInfo, priority));

    aMessage = Get<MessagePool>().Allocate(Message::kTypeIp6, /* aReserveHeader */ 0, Message::Settings(priority));
    VerifyOrExit(aMessage, error = kErrorNoBufs);

    SuccessOrExit(error = Get<Lowpan::Lowpan>().Decompress(*aMessage, aRxInfo.mMacAddrs, frameData, aDatagramSize));

    SuccessOrExit(error = aMessage->AppendData(frameData));
    aMessage->MoveOffset(frameData.GetLength());

exit:
    return error;
}

void MeshForwarder::HandleLowpanHc(RxInfo &aRxInfo)
{
    Error    error   = kErrorNone;
    Message *message = nullptr;

#if OPENTHREAD_FTD
    UpdateEidRlocCacheAndStaleChild(aRxInfo);
#endif

    SuccessOrExit(error = FrameToMessage(aRxInfo, 0, message));

    message->UpdateLinkInfoFrom(aRxInfo.mLinkInfo);

    SuccessOrExit(error = Get<Ip6::Filter>().Apply(*message));

#if OPENTHREAD_FTD
    CheckReachabilityToSendIcmpError(*message, aRxInfo.mMacAddrs);
#endif

exit:

    if (error == kErrorNone)
    {
        IgnoreError(HandleDatagram(*message, aRxInfo.GetSrcAddr()));
    }
    else
    {
        LogLowpanHcFrameDrop(error, aRxInfo);
        FreeMessage(message);
    }
}

Error MeshForwarder::HandleDatagram(Message &aMessage, const Mac::Address &aMacSource)
{
#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
    if (FilterMultiPanDatagram(aMessage, aMacSource) != kErrorNone)
    {
        LogMultiPan("Dropped a TMF request from an end device on PAN 0x%04x", aMessage.GetPanId());
        aMessage.Free();
        return kErrorDrop;
    }
#endif

#if OPENTHREAD_CONFIG_HISTORY_TRACKER_ENABLE
    Get<HistoryTracker::Local>().RecordRxMessage(aMessage, aMacSource);
#endif

    LogMessage(kMessageReceive, aMessage, kErrorNone, &aMacSource);

    mCounters.UpdateOnRx(aMessage);

    aMessage.SetLoopbackToHostAllowed(true);
    aMessage.SetOrigin(Message::kOriginThreadNetif);

    return Get<Ip6::Ip6>().HandleDatagram(OwnedPtr<Message>(&aMessage));
}

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

// Multi-PAN: a device on an end-device (group) PAN only holds that
// PAN's key, and must not be able to use the infrastructure network as
// more than a parent. Its IPv6 traffic is forwarded normally, except
// that:
//
// - it can only make the TMF requests of an allowlist (see
//   `ClassifyTmfRequestFromEndDevice()`),
// - it cannot send to the Border Agent UDP port,
// - its IPv6 source address can't be the locator (RLOC or ALOC) of
//   another device, and its Mesh Header source is its own RLOC16,
// - its fragments of a Mesh Header datagram can't overwrite what the
//   first fragment (the one that was checked) has covered.
//
// These are enforced at the parent, which is the only node that can
// still tell where a frame came from.

MeshForwarder::TmfVerdict MeshForwarder::ClassifyTmfRequestFromEndDevice(const uint8_t *aCoap,
                                                                        uint16_t       aReadLength,
                                                                        uint16_t       aTotalLength)
{
    // Parses just enough of a CoAP message to get its Uri-Path. This
    // is an allowlist, and fails closed:
    //
    // - A response (class 2-5) and an empty message are left to the
    //   TMF agent at the destination.
    // - A request (GET, POST, PUT, DELETE) is allowed only if its
    //   Uri-Path is `n/mr` (Multicast Listener Registration). Address
    //   Solicit (`a/as`) is refused ("no address available") instead
    //   of dropped. Every other request is denied.
    // - Anything that doesn't parse (reserved codes, token longer than
    //   8, option delta or length of 15 that is not the payload
    //   marker, options running past what was read before the payload
    //   marker or the end of the message, a message longer than what
    //   was read where the options did not end) is denied.

    static constexpr uint8_t  kUriPathOption   = 11;
    static constexpr uint16_t kMaxPathLength   = 16;
    static constexpr uint8_t  kPayloadMarker   = 0xff;
    static constexpr uint8_t  kHeaderLength    = 4;
    static constexpr uint8_t  kMaxTokenLength  = 8;
    static constexpr uint8_t  kVersion         = 1;
    static constexpr uint8_t  kMinResponseCode = 64;  // Class 2.
    static constexpr uint8_t  kMaxResponseCode = 191; // Class 5.

    TmfVerdict verdict = kTmfDeny;
    char       path[kMaxPathLength + 1];
    uint16_t   pathLength   = 0;
    uint32_t   optionNumber = 0;
    uint32_t   pos;
    uint8_t    code;

    VerifyOrExit(aReadLength >= kHeaderLength);
    code = aCoap[1];

    if (code == 0)
    {
        // Empty message.
        verdict = kTmfAllow;
        ExitNow();
    }

    if ((code >= kMinResponseCode) && (code <= kMaxResponseCode))
    {
        verdict = kTmfAllow;
        ExitNow();
    }

    VerifyOrExit((code >= 1) && (code <= 4)); // GET, POST, PUT, DELETE
    VerifyOrExit((aCoap[0] >> 6) == kVersion);
    VerifyOrExit((aCoap[0] & 0x0f) <= kMaxTokenLength);

    pos = kHeaderLength + (aCoap[0] & 0x0f);
    VerifyOrExit(pos <= aReadLength);

    while ((pos < aReadLength) && (aCoap[pos] != kPayloadMarker))
    {
        uint32_t fields[2] = {static_cast<uint32_t>(aCoap[pos] >> 4), static_cast<uint32_t>(aCoap[pos] & 0x0f)};

        pos++;

        for (uint32_t &field : fields)
        {
            if (field == 13)
            {
                VerifyOrExit(pos < aReadLength);
                field = 13 + aCoap[pos++];
            }
            else if (field == 14)
            {
                VerifyOrExit(pos + 1 < aReadLength);
                field = 269 + ((static_cast<uint32_t>(aCoap[pos]) << 8) | aCoap[pos + 1]);
                pos += 2;
            }
            else if (field == 15)
            {
                ExitNow();
            }
        }

        optionNumber += fields[0];

        VerifyOrExit(pos + fields[1] <= aReadLength);

        if (optionNumber == kUriPathOption)
        {
            uint32_t newLength = pathLength + ((pathLength > 0) ? 1 : 0) + fields[1];

            VerifyOrExit(newLength <= kMaxPathLength);

            if (pathLength > 0)
            {
                path[pathLength++] = '/';
            }

            for (uint32_t i = 0; i < fields[1]; i++)
            {
                // A zero byte could end the path early when compared.
                VerifyOrExit(aCoap[pos + i] != 0);
                path[pathLength++] = static_cast<char>(aCoap[pos + i]);
            }
        }

        pos += fields[1];
    }

    if (pos >= aReadLength)
    {
        // The options ended with no payload marker: the message must
        // end here, as far as it was read.
        VerifyOrExit(aReadLength == aTotalLength);
    }

    path[pathLength] = '\0';

    if (StringMatch(path, UriToString<kUriMlr>()))
    {
        verdict = kTmfAllow;
    }
    else if (StringMatch(path, UriToString<kUriAddressSolicit>()))
    {
        verdict = kTmfRefuseSolicit;
    }

exit:
    return verdict;
}

Error MeshForwarder::ApplyTmfVerdict(const Ip6::Address &aSource,
                                     const uint8_t      *aCoap,
                                     uint16_t            aReadLength,
                                     uint16_t            aTotalLength)
{
    Error error = kErrorNone;

    switch (ClassifyTmfRequestFromEndDevice(aCoap, aReadLength, aTotalLength))
    {
    case kTmfAllow:
        break;

    case kTmfRefuseSolicit:
        // A stock router-eligible end device asks for a router ID. It
        // gets the standard refusal a Leader with no free router ID
        // sends, so it stays a child and retries later. No router ID
        // is ever allocated for it.
        Get<Mle::Mle>().RefuseAddressSolicitFromEndDevice(aSource, aCoap, aReadLength);
        error = kErrorDrop;
        break;

    case kTmfDeny:
        error = kErrorDrop;
        break;
    }

    return error;
}

Child *MeshForwarder::FindMultiPanSender(const Mac::Address &aMacSource, Mac::PanId aPanId)
{
    // Finds the valid (or restoring) child on PAN `aPanId` that a
    // frame came from.

    Child *child = Get<ChildTable>().FindChild(aMacSource, Child::kInStateValidOrRestoring);

    if ((child != nullptr) && (child->GetPanId() != aPanId))
    {
        child = nullptr;
    }

    return child;
}

bool MeshForwarder::IsMultiPanSourceAllowed(const Child &aChild, const Ip6::Address &aSource)
{
    // An IPv6 source that is a locator (RLOC or ALOC) must be the
    // RLOC of the child itself: an end device can't send as another
    // device, or as an anycast service.

    const Ip6::InterfaceIdentifier &iid = aSource.GetIid();

    return !iid.IsLocator() || (!iid.IsAnycastLocator() && (iid.GetLocator() == aChild.GetRloc16()));
}

bool MeshForwarder::IsMultiPanPortBlocked(uint16_t aPort) const
{
    // Ports an end device is never allowed to send to.

    bool blocked = false;

#if OPENTHREAD_CONFIG_BORDER_AGENT_ENABLE
    blocked = (aPort != 0) && (aPort == Get<MeshCoP::BorderAgent::Manager>().GetUdpPort());
#else
    OT_UNUSED_VARIABLE(aPort);
#endif

    return blocked;
}

void MeshForwarder::RecordMultiPanFirstFragment(uint16_t                      aMeshSource,
                                                const Lowpan::FragmentHeader &aFragmentHeader,
                                                uint16_t                      aCoveredLength)
{
    // Records the first fragment of a datagram that an end device sent
    // in a Mesh Header frame, and that was checked. A next fragment
    // is only accepted if it starts after what this one covered, so
    // it can't change the headers (or the part of the payload) that
    // were checked.

    TimeMilli               now    = TimerMilli::GetNow();
    MultiPanFragmentRecord *record = nullptr;

    for (MultiPanFragmentRecord &entry : mMultiPanFragmentRecords)
    {
        if (entry.mInUse && (entry.mMeshSource == aMeshSource) &&
            (entry.mDatagramTag == aFragmentHeader.GetDatagramTag()) &&
            (entry.mDatagramSize == aFragmentHeader.GetDatagramSize()))
        {
            // A retransmission of the same first fragment.
            record = &entry;
            break;
        }
    }

    if (record == nullptr)
    {
        for (MultiPanFragmentRecord &entry : mMultiPanFragmentRecords)
        {
            if (!entry.mInUse || (now - entry.mTime >= kMultiPanFragmentRecordLifetime))
            {
                record = &entry;
                break;
            }
        }
    }

    if (record == nullptr)
    {
        // Reuse the oldest one.
        record = &mMultiPanFragmentRecords[0];

        for (MultiPanFragmentRecord &entry : mMultiPanFragmentRecords)
        {
            if (now - entry.mTime > now - record->mTime)
            {
                record = &entry;
            }
        }
    }

    record->mInUse        = true;
    record->mMeshSource   = aMeshSource;
    record->mDatagramTag  = aFragmentHeader.GetDatagramTag();
    record->mDatagramSize = aFragmentHeader.GetDatagramSize();
    record->mMinOffset    = static_cast<uint16_t>((aCoveredLength + 7) & ~static_cast<uint16_t>(7));
    record->mTime         = now;
}

Error MeshForwarder::CheckMultiPanNextFragment(uint16_t                      aMeshSource,
                                               const Lowpan::FragmentHeader &aFragmentHeader) const
{
    Error     error = kErrorDrop;
    TimeMilli now   = TimerMilli::GetNow();

    for (const MultiPanFragmentRecord &entry : mMultiPanFragmentRecords)
    {
        if (entry.mInUse && (now - entry.mTime < kMultiPanFragmentRecordLifetime) &&
            (entry.mMeshSource == aMeshSource) && (entry.mDatagramTag == aFragmentHeader.GetDatagramTag()) &&
            (entry.mDatagramSize == aFragmentHeader.GetDatagramSize()))
        {
            VerifyOrExit(aFragmentHeader.GetDatagramOffset() >= entry.mMinOffset);
            ExitNow(error = kErrorNone);
        }
    }

exit:
    return error;
}

Error MeshForwarder::FilterMultiPanDatagram(const Message &aMessage, const Mac::Address &aMacSource)
{
    // Walks the IPv6 header chain (Hop-by-Hop / Destination Options and
    // IPv6-in-IPv6, as MPL uses) to the UDP header, so that wrapping a
    // request doesn't get it past the check.
    //
    // A datagram that was received with link security (so it was
    // authenticated with the key of the PAN) must come from a valid
    // child of that PAN, and its IPv6 source addresses (outer and
    // inner) can't be the locator of another device.

    static constexpr uint8_t  kMaxHeaders  = 6;
    static constexpr uint16_t kMaxCoapRead = 256;

    Error       error = kErrorNone;
    Ip6::Header ip6Header;
    uint16_t    offset = 0;
    uint8_t     nextHeader;
    uint8_t     coap[kMaxCoapRead];
    uint16_t    coapLength;
    Child      *child = nullptr;

    VerifyOrExit(Get<KeyManager>().IsEndDevicePan(aMessage.GetPanId()));

    if (aMessage.IsLinkSecurityEnabled())
    {
        child = FindMultiPanSender(aMacSource, aMessage.GetPanId());
        VerifyOrExit(child != nullptr, error = kErrorDrop);
    }

    VerifyOrExit(aMessage.Read(offset, ip6Header) == kErrorNone, error = kErrorDrop);
    VerifyOrExit((child == nullptr) || IsMultiPanSourceAllowed(*child, ip6Header.GetSource()), error = kErrorDrop);
    nextHeader = ip6Header.GetNextHeader();
    offset += sizeof(Ip6::Header);

    for (uint8_t i = 0; i < kMaxHeaders; i++)
    {
        switch (nextHeader)
        {
        case Ip6::kProtoHopOpts:
        case Ip6::kProtoDstOpts:
        {
            Ip6::ExtensionHeader extHeader;

            VerifyOrExit(aMessage.Read(offset, extHeader) == kErrorNone, error = kErrorDrop);
            nextHeader = extHeader.GetNextHeader();
            offset += extHeader.GetSize();
            break;
        }

        case Ip6::kProtoIp6:
            VerifyOrExit(aMessage.Read(offset, ip6Header) == kErrorNone, error = kErrorDrop);
            VerifyOrExit((child == nullptr) || IsMultiPanSourceAllowed(*child, ip6Header.GetSource()),
                         error = kErrorDrop);
            nextHeader = ip6Header.GetNextHeader();
            offset += sizeof(Ip6::Header);
            break;

        case Ip6::kProtoUdp:
        {
            Ip6::Udp::Header udpHeader;

            VerifyOrExit(aMessage.Read(offset, udpHeader) == kErrorNone, error = kErrorDrop);
            VerifyOrExit(!IsMultiPanPortBlocked(udpHeader.GetDestinationPort()), error = kErrorDrop);
            VerifyOrExit(udpHeader.GetDestinationPort() == Tmf::kUdpPort);
            offset += sizeof(Ip6::Udp::Header);

            coapLength = aMessage.ReadBytes(offset, coap, sizeof(coap));
            ExitNow(error = ApplyTmfVerdict(ip6Header.GetSource(), coap, coapLength,
                                            static_cast<uint16_t>(aMessage.GetLength() - offset)));
        }

        default:
            ExitNow();
        }
    }

    // Too many nested headers for a stock end device.
    error = kErrorDrop;

exit:
    return error;
}

Error MeshForwarder::FilterMultiPanMeshFrame(const RxInfo &aRxInfo, const Mac::Address &aNeighborMacSource)
{
    // A Mesh Header frame from an end-device PAN child (a stock FTD
    // child sends one whenever the destination isn't its parent) is
    // forwarded without being reassembled, so check its first fragment
    // here, and record it. A later fragment is only let through if
    // its first fragment was, and it starts after what the first
    // fragment covered. A fragmented TMF datagram is never let
    // through.
    //
    // `aRxInfo.mMacAddrs` holds the Mesh Header source and
    // destination, and `aNeighborMacSource` the MAC source of the frame.

    Error                  error     = kErrorNone;
    FrameData              frameData = aRxInfo.mFrameData;
    Lowpan::FragmentHeader fragmentHeader;
    Ip6::Header            ip6Header;
    bool                   nextHeaderCompressed;
    bool                   isFragment = false;
    uint16_t               coveredLength;
    uint16_t               meshSource;
    Child                 *child;

    VerifyOrExit(Get<KeyManager>().IsEndDevicePan(aRxInfo.mLinkInfo.mPanId));

    // The sender must be a valid child of this PAN, and the Mesh
    // Header source its own RLOC16.

    child = FindMultiPanSender(aNeighborMacSource, aRxInfo.mLinkInfo.mPanId);
    VerifyOrExit(child != nullptr, error = kErrorDrop);

    VerifyOrExit(aRxInfo.mMacAddrs.mSource.IsShort(), error = kErrorDrop);
    meshSource = aRxInfo.mMacAddrs.mSource.GetShort();
    VerifyOrExit(meshSource == child->GetRloc16(), error = kErrorDrop);

    if (fragmentHeader.ParseFrom(frameData) == kErrorNone)
    {
        if (fragmentHeader.GetDatagramOffset() != 0)
        {
            ExitNow(error = CheckMultiPanNextFragment(meshSource, fragmentHeader));
        }

        isFragment = true;
    }

    VerifyOrExit(Lowpan::Lowpan::IsLowpanHc(frameData), error = kErrorDrop);
    error = Get<Lowpan::Lowpan>().DecompressBaseHeader(ip6Header, nextHeaderCompressed, aRxInfo.mMacAddrs, frameData);
    VerifyOrExit(error == kErrorNone, error = kErrorDrop);

    VerifyOrExit(IsMultiPanSourceAllowed(*child, ip6Header.GetSource()), error = kErrorDrop);

    coveredLength = sizeof(Ip6::Header);

    switch (ip6Header.GetNextHeader())
    {
    case Ip6::kProtoUdp:
    {
        Ip6::Udp::Header udpHeader;

        if (nextHeaderCompressed)
        {
            VerifyOrExit(Lowpan::Lowpan::DecompressUdpHeader(udpHeader, frameData) == kErrorNone, error = kErrorDrop);
        }
        else
        {
            VerifyOrExit(frameData.Read(udpHeader) == kErrorNone, error = kErrorDrop);
        }

        coveredLength += static_cast<uint16_t>(sizeof(Ip6::Udp::Header) + frameData.GetLength());

        VerifyOrExit(!IsMultiPanPortBlocked(udpHeader.GetDestinationPort()), error = kErrorDrop);

        if (udpHeader.GetDestinationPort() == Tmf::kUdpPort)
        {
            VerifyOrExit(!isFragment, error = kErrorDrop);
            error = ApplyTmfVerdict(ip6Header.GetSource(), frameData.GetBytes(), frameData.GetLength(),
                                    frameData.GetLength());
            VerifyOrExit(error == kErrorNone);
        }

        break;
    }

    case Ip6::kProtoIcmp6:
    case Ip6::kProtoTcp:
        coveredLength += frameData.GetLength();
        break;

    default:
        // Mesh Header frames are unicast; a stock end device doesn't
        // send unicast with extension headers or encapsulation.
        ExitNow(error = kErrorDrop);
    }

    if (isFragment)
    {
        RecordMultiPanFirstFragment(meshSource, fragmentHeader, coveredLength);
    }

exit:
    return error;
}

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

Error MeshForwarder::GetFramePriority(RxInfo &aRxInfo, Message::Priority &aPriority)
{
    Error error = kErrorNone;

    SuccessOrExit(error = aRxInfo.ParseIp6Headers());

    aPriority = Ip6::Ip6::DscpToPriority(aRxInfo.mIp6Headers.GetIp6Header().GetDscp());

    // Only ICMPv6 error messages are prioritized.
    if (aRxInfo.mIp6Headers.IsIcmp6() && aRxInfo.mIp6Headers.GetIcmpHeader().IsError())
    {
        aPriority = Message::kPriorityNet;
    }

    if (aRxInfo.mIp6Headers.IsUdp())
    {
        uint16_t destPort = aRxInfo.mIp6Headers.GetUdpHeader().GetDestinationPort();

        if (destPort == Mle::kUdpPort)
        {
            aPriority = Message::kPriorityNet;
        }
        else if (Get<Tmf::Agent>().IsTmfMessage(aRxInfo.mIp6Headers.GetSourceAddress(),
                                                aRxInfo.mIp6Headers.GetDestinationAddress(), destPort))
        {
            aPriority = Tmf::Agent::DscpToPriority(aRxInfo.mIp6Headers.GetIp6Header().GetDscp());
        }
    }

exit:
    return error;
}

#if OPENTHREAD_CONFIG_REFERENCE_DEVICE_ENABLE
Error MeshForwarder::SendEmptyMessage(void)
{
    Error             error = kErrorNone;
    OwnedPtr<Message> messagePtr;

    VerifyOrExit(mEnabled && !Get<Mac::Mac>().GetRxOnWhenIdle() &&
                     Get<Mle::Mle>().GetParent().IsStateValidOrRestoring(),
                 error = kErrorInvalidState);

    messagePtr.Reset(Get<MessagePool>().Allocate(Message::kTypeMacEmptyData));
    VerifyOrExit(messagePtr != nullptr, error = kErrorNoBufs);

    SendMessage(messagePtr.PassOwnership());

exit:
    LogDebg("Send empty message, error:%s", ErrorToString(error));
    return error;
}
#endif

//- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
// Log methods

// LCOV_EXCL_START

#if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_NOTE)

const char *MeshForwarder::MessageActionToString(MessageAction aAction, Error aError)
{
#define MessageActionMapList(_)                              \
    _(kMessageReceive, "Received")                           \
    _(kMessageTransmit, "Sent")                              \
    _(kMessagePrepareIndirect, "Prepping indir tx")          \
    _(kMessageDrop, "Dropping")                              \
    _(kMessageReassemblyDrop, "Dropping (reassembly queue)") \
    _(kMessageEvict, "Evicting (no msg buff)")               \
    _(kMessageFullQueueEvict, "Evicting (dir queue full)")   \
    _(kMessageFullQueueDrop, "Dropping (dir queue full)")    \
    QueueMgmntMessageActionMapList(_)

#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
#define QueueMgmntMessageActionMapList(_) \
    _(kMessageMarkEcn, "Marked ECN")      \
    _(kMessageQueueMgmtDrop, "Dropping (queue mgmt)")
#else
#define QueueMgmntMessageActionMapList(_)
#endif

    DefineEnumStringArray(MessageActionMapList);

    const char *string = kStrings[aAction];

    if ((aAction == kMessageTransmit) && (aError != kErrorNone))
    {
        string = "Failed to send";
    }

    return string;
}

const char *MeshForwarder::MessagePriorityToString(const Message &aMessage)
{
    return Message::PriorityToString(aMessage.GetPriority());
}

#if OPENTHREAD_CONFIG_LOG_SRC_DST_IP_ADDRESSES

void MeshForwarder::LogIp6SourceDestAddresses(const Ip6::Headers &aHeaders, LogLevel aLogLevel)
{
    LogIp6AddressAndPort("src", aHeaders.GetSourceAddress(), aHeaders.GetSourcePort(), aLogLevel);
    LogIp6AddressAndPort("dst", aHeaders.GetDestinationAddress(), aHeaders.GetDestinationPort(), aLogLevel);
}

void MeshForwarder::LogIp6AddressAndPort(const char         *aLabel,
                                         const Ip6::Address &aAddress,
                                         uint16_t            aPort,
                                         LogLevel            aLogLevel)
{
    Ip6::SockAddr::InfoString string;

    string.Append("[%s]", aAddress.ToString().AsCString());

    if (aPort != 0)
    {
        string.Append(":%u", aPort);
    }

    LogAt(aLogLevel, "    %s:%s", aLabel, string.AsCString());
}

#else

void MeshForwarder::LogIp6SourceDestAddresses(const Ip6::Headers &, LogLevel) {}

#endif // #if OPENTHREAD_CONFIG_LOG_SRC_DST_IP_ADDRESSES

void MeshForwarder::LogIp6Message(MessageAction       aAction,
                                  const Message      &aMessage,
                                  const Mac::Address *aMacAddress,
                                  Error               aError,
                                  LogLevel            aLogLevel)
{
    Ip6::Headers              headers;
    String<kMaxLogStringSize> string;

    SuccessOrExit(headers.ParseFrom(aMessage));

    string.Append("%s IPv6 %s msg, len:%u, chksum:%04x, ecn:%s, ", MessageActionToString(aAction, aError),
                  Ip6::Ip6::IpProtoToString(headers.GetIpProto()), aMessage.GetLength(), headers.GetChecksum(),
                  Ip6::Ip6::EcnToString(headers.GetEcn()));

    AppendMacAddrToLogString(string, aAction, aMacAddress);
    AppendSecErrorPrioRssRadioLabelsToLogString(string, aAction, aMessage, aError);

    LogAt(aLogLevel, "%s", string.AsCString());

    if (aAction != kMessagePrepareIndirect)
    {
        LogIp6SourceDestAddresses(headers, aLogLevel);
    }

exit:
    return;
}

void MeshForwarder::AppendMacAddrToLogString(StringWriter       &aString,
                                             MessageAction       aAction,
                                             const Mac::Address *aMacAddress)
{
    VerifyOrExit(aMacAddress != nullptr);

    if (aAction == kMessageReceive)
    {
        aString.Append("from:");
    }
    else
    {
        aString.Append("to:");
    }

    aString.Append("%s, ", aMacAddress->ToString().AsCString());

exit:
    return;
}

void MeshForwarder::AppendSecErrorPrioRssRadioLabelsToLogString(StringWriter  &aString,
                                                                MessageAction  aAction,
                                                                const Message &aMessage,
                                                                Error          aError)
{
    aString.Append("sec:%s, ", ToYesNo(aMessage.IsLinkSecurityEnabled()));

    if (aError != kErrorNone)
    {
        aString.Append("error:%s, ", ErrorToString(aError));
    }

    aString.Append("prio:%s", MessagePriorityToString(aMessage));

    if ((aAction == kMessageReceive) || (aAction == kMessageReassemblyDrop))
    {
        aString.Append(", rss:%s", aMessage.GetRssAverager().ToString().AsCString());
    }

#if OPENTHREAD_CONFIG_MULTI_RADIO
    aString.Append(", radio:%s", aMessage.IsRadioTypeSet() ? Radio::TypeToString(aMessage.GetRadioType()) : "all");
#endif
}

void MeshForwarder::LogMessage(MessageAction aAction, const Message &aMessage)
{
    LogMessage(aAction, aMessage, kErrorNone);
}

void MeshForwarder::LogMessage(MessageAction aAction, const Message &aMessage, Error aError)
{
    LogMessage(aAction, aMessage, aError, nullptr);
}

void MeshForwarder::LogMessage(MessageAction       aAction,
                               const Message      &aMessage,
                               Error               aError,
                               const Mac::Address *aMacAddress)

{
    LogLevel logLevel = kLogLevelInfo;

    switch (aAction)
    {
    case kMessageReceive:
    case kMessageTransmit:
    case kMessagePrepareIndirect:
#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
    case kMessageMarkEcn:
#endif
        logLevel = (aError == kErrorNone) ? kLogLevelInfo : kLogLevelNote;
        break;

    case kMessageDrop:
    case kMessageReassemblyDrop:
    case kMessageFullQueueDrop:
    case kMessageEvict:
    case kMessageFullQueueEvict:
#if OPENTHREAD_CONFIG_DELAY_AWARE_QUEUE_MANAGEMENT_ENABLE
    case kMessageQueueMgmtDrop:
#endif
        // default kLogLevelInfo for dropped message
        break;
    }

    VerifyOrExit(GetInstance().GetLogLevel() >= logLevel);

    switch (aMessage.GetType())
    {
    case Message::kTypeIp6:
        LogIp6Message(aAction, aMessage, aMacAddress, aError, logLevel);
        break;

#if OPENTHREAD_FTD
    case Message::kType6lowpan:
        LogMeshMessage(aAction, aMessage, aMacAddress, aError, logLevel);
        break;
#endif

    default:
        break;
    }

exit:
    return;
}

#else // #if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_NOTE)

void MeshForwarder::LogMessage(MessageAction, const Message &) {}

void MeshForwarder::LogMessage(MessageAction, const Message &, Error) {}

void MeshForwarder::LogMessage(MessageAction, const Message &, Error, const Mac::Address *) {}

#endif // #if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_NOTE)

#if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_INFO)

void MeshForwarder::LogFrame(const char *aActionText, const Mac::Frame::ParseInfo &aFrameInfo, Error aError)
{
    if (aError != kErrorNone)
    {
        LogInfo("%s, aError:%s, %s", aActionText, ErrorToString(aError), aFrameInfo.ToInfoString().AsCString());
    }
    else
    {
        LogInfo("%s, %s", aActionText, aFrameInfo.ToInfoString().AsCString());
    }
}

void MeshForwarder::LogFragmentFrameDrop(Error                         aError,
                                         const RxInfo                 &aRxInfo,
                                         const Lowpan::FragmentHeader &aFragmentHeader)
{
    LogInfo("Dropping rx frag frame, error:%s, %s, tag:%d, offset:%d, dglen:%d", ErrorToString(aError),
            aRxInfo.ToString().AsCString(), aFragmentHeader.GetDatagramTag(), aFragmentHeader.GetDatagramOffset(),
            aFragmentHeader.GetDatagramSize());
}

void MeshForwarder::LogLowpanHcFrameDrop(Error aError, const RxInfo &aRxInfo)
{
    LogInfo("Dropping rx lowpan HC frame, error:%s, %s", ErrorToString(aError), aRxInfo.ToString().AsCString());
}

MeshForwarder::RxInfo::InfoString MeshForwarder::RxInfo::ToString(void) const
{
    InfoString string;

    string.Append("len:%d, src:%s, dst:%s, sec:%s", mFrameData.GetLength(), GetSrcAddr().ToString().AsCString(),
                  GetDstAddr().ToString().AsCString(), ToYesNo(IsLinkSecurityEnabled()));

    return string;
}

#else // #if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_INFO)

void MeshForwarder::LogFrame(const char *, const Mac::Frame::ParseInfo &, Error) {}

void MeshForwarder::LogFragmentFrameDrop(Error, const RxInfo &, const Lowpan::FragmentHeader &) {}

void MeshForwarder::LogLowpanHcFrameDrop(Error, const RxInfo &) {}

#endif // #if OT_SHOULD_LOG_AT(OT_LOG_LEVEL_INFO)

// LCOV_EXCL_STOP

} // namespace ot
