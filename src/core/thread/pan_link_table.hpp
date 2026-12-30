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
 *   This file includes definitions for the Multi-PAN link table (which networks may exchange traffic).
 */

#ifndef OT_CORE_THREAD_PAN_LINK_TABLE_HPP_
#define OT_CORE_THREAD_PAN_LINK_TABLE_HPP_

#include "openthread-core-config.h"

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#include "common/error.hpp"
#include "common/locator.hpp"
#include "common/non_copyable.hpp"
#include "common/time.hpp"
#include "mac/mac_types.hpp"
#include "thread/key_manager.hpp"

namespace ot {

/**
 * Represents the Multi-PAN link table.
 *
 * A Multi-PAN router serves several networks: its own PAN (the main network) and the PANs of the PAN ID list, each
 * with its own key. Two networks exchange traffic through the router only if a link exists between them. A link is
 * two-way. Traffic inside one network and traffic between a device and the router itself need no link.
 *
 * The table is a symmetric bit matrix indexed by the position of a network: position zero is the main network and
 * position `i + 1` is entry `i` of the PAN ID list. The links are kept in non-volatile settings.
 */
class PanLinkTable : public InstanceLocator, private NonCopyable
{
public:
    /**
     * Maximum number of networks (the main network and the listed PANs that can have keys).
     */
    static constexpr uint8_t kMaxNetworks = KeyManager::kMaxPans;

    /**
     * The PAN ID used for a sender that is on no network (not a neighbor). It is linked to nothing.
     */
    static constexpr Mac::PanId kPanIdNone = Mac::kPanIdBroadcast;

    /**
     * Represents an iterator over the links.
     */
    typedef uint16_t Iterator;

    /**
     * The initial value of an `Iterator`.
     */
    static constexpr Iterator kIteratorInit = 0;

    /**
     * Initializes the link table.
     *
     * @param[in]  aInstance  A reference to the OpenThread instance.
     */
    explicit PanLinkTable(Instance &aInstance);

    /**
     * Adds a link between two networks.
     *
     * A network is given by its PAN ID. The main network is given by the router's own PAN ID.
     *
     * @param[in] aPanIdA  The PAN ID of the first network.
     * @param[in] aPanIdB  The PAN ID of the second network.
     *
     * @retval kErrorNone         The link exists now (it is not an error to add it again).
     * @retval kErrorInvalidArgs  @p aPanIdA and @p aPanIdB are the same network.
     * @retval kErrorNotFound     A PAN ID is neither the router's own nor in the PAN ID list.
     */
    Error AddLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB);

    /**
     * Removes the link between two networks.
     *
     * @param[in] aPanIdA  The PAN ID of the first network.
     * @param[in] aPanIdB  The PAN ID of the second network.
     *
     * @retval kErrorNone      The link was removed.
     * @retval kErrorNotFound  There is no such link.
     */
    Error RemoveLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB);

    /**
     * Removes all links.
     */
    void ClearAllLinks(void);

    /**
     * Removes all links of one network.
     *
     * Called when the PAN stops being that network: it is handed to a new device or group, or its group is unbound.
     * A PAN that is used again never inherits links.
     *
     * @param[in] aPanId  The PAN ID of the network.
     */
    void ClearLinksOf(Mac::PanId aPanId);

    /**
     * Gets the next link.
     *
     * Each link is reported once.
     *
     * @param[in,out] aIterator  The iterator. Set it to `kIteratorInit` to get the first link.
     * @param[out]    aPanIdA    The PAN ID of the first network of the link.
     * @param[out]    aPanIdB    The PAN ID of the second network of the link.
     *
     * @retval kErrorNone      Found a link; @p aPanIdA, @p aPanIdB and @p aIterator are updated.
     * @retval kErrorNotFound  No more links.
     */
    Error GetNextLink(Iterator &aIterator, Mac::PanId &aPanIdA, Mac::PanId &aPanIdB) const;

    /**
     * Indicates whether traffic may go from one network to another.
     *
     * @param[in] aSrcPanId  The PAN ID of the sender's network.
     * @param[in] aDstPanId  The PAN ID of the destination's network.
     *
     * @retval TRUE   The two are the same network, or a link exists between them.
     * @retval FALSE  The networks are different and not linked, or the sender is on no network.
     */
    bool IsAllowed(Mac::PanId aSrcPanId, Mac::PanId aDstPanId) const
    {
        return (aSrcPanId != kPanIdNone) && ((aSrcPanId == aDstPanId) || HasLink(aSrcPanId, aDstPanId));
    }

    /**
     * Counts a packet that was refused for lack of a link, and logs it (at most one line per second).
     *
     * @param[in] aSrcPanId  The PAN ID of the sender's network.
     * @param[in] aDstPanId  The PAN ID of the destination's network.
     */
    void RecordRefusal(Mac::PanId aSrcPanId, Mac::PanId aDstPanId);

    /**
     * Gets the number of packets refused for lack of a link.
     *
     * @returns The number of refused packets.
     */
    uint32_t GetRefusedCount(void) const { return mRefusedCount; }

    /**
     * Resets the number of refused packets to zero.
     */
    void ResetRefusedCount(void) { mRefusedCount = 0; }

    /**
     * Records that a received packet was dropped because its sender wrote a source address that is not its own.
     *
     * @param[out] aCount  The number of packets dropped for this reason so far.
     *
     * @retval TRUE   A log line is due (at most one per second).
     * @retval FALSE  A log line was written less than a second ago.
     */
    bool RecordSourceDrop(uint32_t &aCount);

    /**
     * Updates the table for a new PAN ID list.
     *
     * MUST be called before the `KeyManager` replaces its PAN ID list. Links follow their PAN IDs to the new
     * positions. The links of a PAN that is not in the new list are deleted.
     *
     * @param[in] aNewPanIds  The new PAN ID list.
     */
    void HandlePanIdListChange(const otPanIdList &aNewPanIds);

    /**
     * Restores the links from non-volatile settings.
     *
     * MUST be called after the Active Dataset (and so the PAN ID list) is restored.
     */
    void Restore(void);

private:
    static constexpr uint8_t  kSettingsVersion    = 1;
    static constexpr uint32_t kRefusalLogInterval = 1000; // In msec.
    static constexpr uint8_t  kNoIndex            = 0xff;

    // Settings blob `MultiPanLinks`: u8 version, u8 n, n x u16 PAN ID
    // (entries 0..n-1 of the PAN ID list when saved), then (n + 1)
    // rows of u64 (row 0 is the main network). Little-endian.
    static constexpr uint16_t kMaxBlobSize =
        2 * sizeof(uint8_t) + (kMaxNetworks - 1) * sizeof(uint16_t) + kMaxNetworks * sizeof(uint64_t);

    static_assert(kMaxNetworks <= 64, "a row of the link table is one uint64_t");

    static uint64_t BitFor(uint8_t aIndex) { return static_cast<uint64_t>(1) << aIndex; }

    uint8_t    GetNumListed(void) const;
    uint8_t    FindIndex(Mac::PanId aPanId) const;
    Mac::PanId GetPanIdAt(uint8_t aIndex) const;
    bool       HasLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB) const;
    void       Save(void) const;
    void       Save(const Mac::PanId *aListedPanIds, uint8_t aNumListed) const;

    uint64_t  mRows[kMaxNetworks];
    uint32_t  mRefusedCount;
    TimeMilli mLastRefusalLogTime;
    bool      mHasLoggedRefusal;
    uint32_t  mSourceDropCount;
    TimeMilli mLastSourceDropLogTime;
    bool      mHasLoggedSourceDrop;
};

} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#endif // OT_CORE_THREAD_PAN_LINK_TABLE_HPP_
