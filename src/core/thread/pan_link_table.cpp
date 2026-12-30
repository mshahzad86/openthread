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
 *   This file implements the Multi-PAN link table.
 */

#include "pan_link_table.hpp"

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD

#include "instance/instance.hpp"

namespace ot {

RegisterLogModule("PanLinkTable");

PanLinkTable::PanLinkTable(Instance &aInstance)
    : InstanceLocator(aInstance)
    , mRefusedCount(0)
    , mLastRefusalLogTime(0)
    , mHasLoggedRefusal(false)
    , mSourceDropCount(0)
    , mLastSourceDropLogTime(0)
    , mHasLoggedSourceDrop(false)
{
    ClearAllBytes(mRows);
}

uint8_t PanLinkTable::GetNumListed(void) const
{
    // Position zero is the main network, so at most `kMaxNetworks - 1`
    // listed PANs have a position (the same PANs that can have keys).

    return Min<uint8_t>(Get<KeyManager>().GetPanIdCount(), kMaxNetworks - 1);
}

uint8_t PanLinkTable::FindIndex(Mac::PanId aPanId) const
{
    const KeyManager &keyManager = Get<KeyManager>();
    uint8_t           index      = kNoIndex;
    uint8_t           numListed;

    VerifyOrExit(aPanId != Get<Mac::Mac>().GetPanId(), index = 0);

    numListed = GetNumListed();

    for (uint8_t i = 0; i < numListed; i++)
    {
        if (keyManager.GetPanIdAt(i) == aPanId)
        {
            index = i + 1;
            break;
        }
    }

exit:
    return index;
}

Mac::PanId PanLinkTable::GetPanIdAt(uint8_t aIndex) const
{
    return (aIndex == 0) ? Get<Mac::Mac>().GetPanId() : Get<KeyManager>().GetPanIdAt(aIndex - 1);
}

bool PanLinkTable::HasLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB) const
{
    bool    hasLink = false;
    uint8_t indexA  = FindIndex(aPanIdA);
    uint8_t indexB;

    VerifyOrExit(indexA != kNoIndex);

    // An empty row is the common case under the default (no links).
    VerifyOrExit(mRows[indexA] != 0);

    indexB = FindIndex(aPanIdB);
    VerifyOrExit(indexB != kNoIndex);

    hasLink = (mRows[indexA] & BitFor(indexB)) != 0;

exit:
    return hasLink;
}

Error PanLinkTable::AddLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB)
{
    Error   error  = kErrorNone;
    uint8_t indexA = FindIndex(aPanIdA);
    uint8_t indexB = FindIndex(aPanIdB);

    VerifyOrExit((indexA != kNoIndex) && (indexB != kNoIndex), error = kErrorNotFound);
    VerifyOrExit(indexA != indexB, error = kErrorInvalidArgs);

    VerifyOrExit((mRows[indexA] & BitFor(indexB)) == 0);

    mRows[indexA] |= BitFor(indexB);
    mRows[indexB] |= BitFor(indexA);

    LogNote("Multi-PAN: link added between PAN 0x%04x and PAN 0x%04x", aPanIdA, aPanIdB);
    Save();

    // An Address Query sent for a packet goes only where that packet
    // may go, and after a query with no answer the router waits
    // before it asks again (15 s, up to 2 min after more failures).
    // The new link can make such an address reachable, so the address
    // cache starts afresh and the next packet is asked for at once.
    Get<AddressResolver>().Clear();

exit:
    return error;
}

Error PanLinkTable::RemoveLink(Mac::PanId aPanIdA, Mac::PanId aPanIdB)
{
    Error   error  = kErrorNone;
    uint8_t indexA = FindIndex(aPanIdA);
    uint8_t indexB = FindIndex(aPanIdB);

    VerifyOrExit((indexA != kNoIndex) && (indexB != kNoIndex), error = kErrorNotFound);
    VerifyOrExit((indexA != indexB) && ((mRows[indexA] & BitFor(indexB)) != 0), error = kErrorNotFound);

    mRows[indexA] &= ~BitFor(indexB);
    mRows[indexB] &= ~BitFor(indexA);

    LogNote("Multi-PAN: link removed between PAN 0x%04x and PAN 0x%04x", aPanIdA, aPanIdB);
    Save();

exit:
    return error;
}

void PanLinkTable::ClearAllLinks(void)
{
    bool hadLinks = false;

    for (uint64_t &row : mRows)
    {
        hadLinks = hadLinks || (row != 0);
        row      = 0;
    }

    VerifyOrExit(hadLinks);

    LogNote("Multi-PAN: all links removed");
    Save();

exit:
    return;
}

void PanLinkTable::ClearLinksOf(Mac::PanId aPanId)
{
    uint8_t index = FindIndex(aPanId);

    VerifyOrExit((index != kNoIndex) && (mRows[index] != 0));

    for (uint64_t &row : mRows)
    {
        row &= ~BitFor(index);
    }

    mRows[index] = 0;

    LogNote("Multi-PAN: links of PAN 0x%04x removed", aPanId);
    Save();

exit:
    return;
}

Error PanLinkTable::GetNextLink(Iterator &aIterator, Mac::PanId &aPanIdA, Mac::PanId &aPanIdB) const
{
    // The iterator is the next (row, column) pair to look at, as
    // `row * kMaxNetworks + column`. Only pairs with `row < column`
    // are reported, so each link is reported once.

    Error    error     = kErrorNotFound;
    uint8_t  numUsed   = GetNumListed() + 1;
    uint16_t lastValue = static_cast<uint16_t>(numUsed) * kMaxNetworks;

    for (uint16_t value = aIterator; value < lastValue; value++)
    {
        uint8_t row    = static_cast<uint8_t>(value / kMaxNetworks);
        uint8_t column = static_cast<uint8_t>(value % kMaxNetworks);

        if ((column <= row) || (column >= numUsed) || ((mRows[row] & BitFor(column)) == 0))
        {
            continue;
        }

        aPanIdA   = GetPanIdAt(row);
        aPanIdB   = GetPanIdAt(column);
        aIterator = value + 1;
        ExitNow(error = kErrorNone);
    }

exit:
    return error;
}

void PanLinkTable::RecordRefusal(Mac::PanId aSrcPanId, Mac::PanId aDstPanId)
{
    TimeMilli now = TimerMilli::GetNow();

    OT_UNUSED_VARIABLE(aSrcPanId);
    OT_UNUSED_VARIABLE(aDstPanId);

    mRefusedCount++;

    VerifyOrExit(!mHasLoggedRefusal || (now - mLastRefusalLogTime >= kRefusalLogInterval));

    mHasLoggedRefusal   = true;
    mLastRefusalLogTime = now;

    LogWarn("Multi-PAN: packet from PAN 0x%04x to PAN 0x%04x refused, no link (%lu refused in total)", aSrcPanId,
            aDstPanId, ToUlong(mRefusedCount));

exit:
    return;
}

bool PanLinkTable::RecordSourceDrop(uint32_t &aCount)
{
    TimeMilli now      = TimerMilli::GetNow();
    bool      isLogDue = !mHasLoggedSourceDrop || (now - mLastSourceDropLogTime >= kRefusalLogInterval);

    aCount = ++mSourceDropCount;

    if (isLogDue)
    {
        mHasLoggedSourceDrop   = true;
        mLastSourceDropLogTime = now;
    }

    return isLogDue;
}

void PanLinkTable::HandlePanIdListChange(const otPanIdList &aNewPanIds)
{
    // A link belongs to two PAN IDs, while the table is indexed by
    // position. So each link is moved to the positions its PAN IDs
    // have in the new list, and is dropped if one of them is gone.

    const KeyManager &keyManager   = Get<KeyManager>();
    uint8_t           numOldListed = GetNumListed();
    uint8_t           numNewListed = Min<uint8_t>(aNewPanIds.mCount, kMaxNetworks - 1);
    uint8_t           newIndexOf[kMaxNetworks];
    uint64_t          newRows[kMaxNetworks];
    bool              didChange = false;

    ClearAllBytes(newRows);

    newIndexOf[0] = 0;

    for (uint8_t i = 0; i < kMaxNetworks - 1; i++)
    {
        newIndexOf[i + 1] = kNoIndex;

        if (i >= numOldListed)
        {
            continue;
        }

        for (uint8_t j = 0; j < numNewListed; j++)
        {
            if (aNewPanIds.mPanIds[j] == keyManager.GetPanIdAt(i))
            {
                newIndexOf[i + 1] = j + 1;
                break;
            }
        }
    }

    for (uint8_t row = 0; row < kMaxNetworks; row++)
    {
        if (mRows[row] == 0)
        {
            continue;
        }

        for (uint8_t column = 0; column < kMaxNetworks; column++)
        {
            if ((mRows[row] & BitFor(column)) == 0)
            {
                continue;
            }

            if ((newIndexOf[row] == kNoIndex) || (newIndexOf[column] == kNoIndex))
            {
                if (row < column)
                {
                    LogNote("Multi-PAN: link between PAN 0x%04x and PAN 0x%04x removed, a PAN left the PAN ID list",
                            GetPanIdAt(row), GetPanIdAt(column));
                }

                continue;
            }

            newRows[newIndexOf[row]] |= BitFor(newIndexOf[column]);
        }
    }

    for (uint8_t row = 0; row < kMaxNetworks; row++)
    {
        didChange  = didChange || (mRows[row] != newRows[row]);
        mRows[row] = newRows[row];
    }

    // The list held by the `KeyManager` is still the old one here,
    // while the rows already follow the new one, so the rows are
    // saved with the new list.
    if (didChange)
    {
        Save(aNewPanIds.mPanIds, numNewListed);
    }
}

void PanLinkTable::Save(void) const
{
    const KeyManager &keyManager = Get<KeyManager>();
    uint8_t           numListed  = GetNumListed();
    Mac::PanId        panIds[kMaxNetworks - 1];

    for (uint8_t i = 0; i < numListed; i++)
    {
        panIds[i] = keyManager.GetPanIdAt(i);
    }

    Save(panIds, numListed);
}

void PanLinkTable::Save(const Mac::PanId *aListedPanIds, uint8_t aNumListed) const
{
    uint8_t  blob[kMaxBlobSize];
    uint16_t length = 0;

    blob[length++] = kSettingsVersion;
    blob[length++] = aNumListed;

    for (uint8_t i = 0; i < aNumListed; i++)
    {
        LittleEndian::WriteUint16(aListedPanIds[i], &blob[length]);
        length += sizeof(uint16_t);
    }

    for (uint8_t row = 0; row <= aNumListed; row++)
    {
        LittleEndian::WriteUint64(mRows[row], &blob[length]);
        length += sizeof(uint64_t);
    }

    LogWarnOnError(Get<SettingsDriver>().Set(SettingsBase::kKeyMultiPanLinks, blob, length), "save Multi-PAN links");
}

void PanLinkTable::Restore(void)
{
    // The saved rows are indexed by the positions of the PAN ID list
    // at the time of saving, which is stored with them. Each link is
    // placed by PAN ID, so it survives a list that changed since. A
    // link whose PAN is no longer in the list is dropped.

    uint8_t  blob[kMaxBlobSize];
    uint16_t length = sizeof(blob);
    uint8_t  numSaved;
    uint16_t rowsOffset;
    uint8_t  indexOf[kMaxNetworks];
    uint16_t numLinks = 0;

    SuccessOrExit(Get<SettingsDriver>().Get(SettingsBase::kKeyMultiPanLinks, blob, &length));
    length = Min<uint16_t>(length, sizeof(blob));
    VerifyOrExit(length >= 2 * sizeof(uint8_t));

    if (blob[0] != kSettingsVersion)
    {
        LogWarn("Ignoring Multi-PAN links with unknown version %u", blob[0]);
        ExitNow();
    }

    numSaved   = blob[1];
    rowsOffset = 2 * sizeof(uint8_t) + numSaved * sizeof(uint16_t);

    VerifyOrExit(numSaved <= kMaxNetworks - 1);
    VerifyOrExit(length >= rowsOffset + (numSaved + 1) * sizeof(uint64_t));

    indexOf[0] = 0;

    for (uint8_t i = 0; i < numSaved; i++)
    {
        Mac::PanId panId = LittleEndian::ReadUint16(&blob[2 * sizeof(uint8_t) + i * sizeof(uint16_t)]);

        // A saved pool PAN that is now the router's own PAN is not
        // the same network any more.
        indexOf[i + 1] = (panId == Get<Mac::Mac>().GetPanId()) ? kNoIndex : FindIndex(panId);
    }

    ClearAllBytes(mRows);

    for (uint8_t row = 0; row <= numSaved; row++)
    {
        uint64_t bits = LittleEndian::ReadUint64(&blob[rowsOffset + row * sizeof(uint64_t)]);

        for (uint8_t column = static_cast<uint8_t>(row + 1); column <= numSaved; column++)
        {
            if (((bits & BitFor(column)) == 0) || (indexOf[row] == kNoIndex) || (indexOf[column] == kNoIndex) ||
                (indexOf[row] == indexOf[column]))
            {
                continue;
            }

            mRows[indexOf[row]] |= BitFor(indexOf[column]);
            mRows[indexOf[column]] |= BitFor(indexOf[row]);
            numLinks++;
        }
    }

    LogInfo("Restored %u Multi-PAN links", numLinks);

exit:
    return;
}

} // namespace ot

#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE && OPENTHREAD_FTD
