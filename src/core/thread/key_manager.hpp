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
 *   This file includes definitions for Thread security material generation.
 */

#ifndef OT_CORE_THREAD_KEY_MANAGER_HPP_
#define OT_CORE_THREAD_KEY_MANAGER_HPP_

#include "openthread-core-config.h"

#include <stdint.h>

#include <openthread/dataset.h>
#include <openthread/platform/crypto.h>

#include "common/as_core_type.hpp"
#include "common/clearable.hpp"
#include "common/encoding.hpp"
#include "common/equatable.hpp"
#include "common/locator.hpp"
#include "common/non_copyable.hpp"
#include "common/random.hpp"
#include "common/timer.hpp"
#include "crypto/hmac_sha256.hpp"
#include "mac/mac_types.hpp"
#include "thread/mle_types.hpp"
#include "thread/pan_id_assignment.hpp"

namespace ot {

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
namespace MeshCoP {
class Dataset;
}
#endif

/**
 * @addtogroup core-security
 *
 * @brief
 *   This module includes definitions for Thread security material generation.
 *
 * @{
 */

/**
 * Represents Security Policy Rotation and Flags.
 */
class SecurityPolicy : public otSecurityPolicy, public Equatable<SecurityPolicy>, public Clearable<SecurityPolicy>
{
public:
    /**
     * Offset between the Thread Version and the Version-threshold valid for Routing.
     */
    static constexpr uint8_t kVersionThresholdOffsetVersion = 3;

    /**
     * Default Key Rotation Time (in unit of hours).
     */
    static constexpr uint16_t kDefaultKeyRotationTime = 672;

    /**
     * Minimum Key Rotation Time (in unit of hours).
     */
    static constexpr uint16_t kMinKeyRotationTime = 2;

    /**
     * Initializes the object with default Key Rotation Time
     * and Security Policy Flags.
     */
    SecurityPolicy(void) { SetToDefault(); }

    /**
     * Sets the Security Policy to default values.
     */
    void SetToDefault(void);

    /**
     * Sets the Security Policy Flags.
     *
     * @param[in]  aFlags        The Security Policy Flags.
     * @param[in]  aFlagsLength  The length of the Security Policy Flags, 1 byte for
     *                           Thread 1.1 devices, and 2 bytes for Thread 1.2 or higher.
     */
    void SetFlags(const uint8_t *aFlags, uint8_t aFlagsLength);

    /**
     * Returns the Security Policy Flags.
     *
     * @param[out] aFlags        A pointer to the Security Policy Flags buffer.
     * @param[in]  aFlagsLength  The length of the Security Policy Flags buffer.
     */
    void GetFlags(uint8_t *aFlags, uint8_t aFlagsLength) const;

private:
    static constexpr uint8_t kDefaultFlags                   = 0xff;
    static constexpr uint8_t kObtainNetworkKeyMask           = 1 << 7;
    static constexpr uint8_t kNativeCommissioningMask        = 1 << 6;
    static constexpr uint8_t kRoutersMask                    = 1 << 5;
    static constexpr uint8_t kExternalCommissioningMask      = 1 << 4;
    static constexpr uint8_t kBeaconsMask                    = 1 << 3;
    static constexpr uint8_t kCommercialCommissioningMask    = 1 << 2;
    static constexpr uint8_t kAutonomousEnrollmentMask       = 1 << 1;
    static constexpr uint8_t kNetworkKeyProvisioningMask     = 1 << 0;
    static constexpr uint8_t kTobleLinkMask                  = 1 << 7;
    static constexpr uint8_t kNonCcmRoutersMask              = 1 << 6;
    static constexpr uint8_t kReservedMask                   = 0x38;
    static constexpr uint8_t kVersionThresholdForRoutingMask = 0x07;

    void SetToDefaultFlags(void);
};

/**
 * Represents a Thread Network Key.
 */
OT_TOOL_PACKED_BEGIN
class NetworkKey : public otNetworkKey, public Equatable<NetworkKey>, public Clearable<NetworkKey>
{
public:
    static constexpr uint8_t kSize = OT_NETWORK_KEY_SIZE; ///< Size of the Thread Network Key (in bytes).

#if OPENTHREAD_FTD || OPENTHREAD_MTD
    /**
     * Generates a cryptographically secure random sequence to populate the Thread Network Key.
     *
     * @retval kErrorNone     Successfully generated a random Thread Network Key.
     * @retval kErrorFailed   Failed to generate random sequence.
     */
    Error GenerateRandom(void) { return Random::Crypto::Fill(*this); }
#endif

} OT_TOOL_PACKED_END;

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
/**
 * Provides a representation for Network Key reference.
 */
typedef otNetworkKeyRef NetworkKeyRef;
#endif

/**
 * Represents a Thread Pre-Shared Key for the Commissioner (PSKc).
 */
OT_TOOL_PACKED_BEGIN
class Pskc : public otPskc, public Equatable<Pskc>, public Clearable<Pskc>
{
public:
    static constexpr uint8_t kSize = OT_PSKC_MAX_SIZE; ///< Size (number of bytes) of the PSKc.

#if OPENTHREAD_FTD || OPENTHREAD_MTD
    /**
     * Generates a cryptographically secure random sequence to populate the Thread PSKc.
     *
     * @retval kErrorNone  Successfully generated a random Thread PSKc.
     */
    Error GenerateRandom(void) { return Random::Crypto::Fill(*this); }
#endif
} OT_TOOL_PACKED_END;

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
/**
 * Provides a representation for Network Key reference.
 */
typedef otPskcRef PskcRef;
#endif

/**
 *
 * Represents a Key Encryption Key (KEK).
 */
typedef Mac::Key Kek;

/**
 *
 * Represents a Key Material for Key Encryption Key (KEK).
 */
typedef Mac::KeyMaterial KekKeyMaterial;

/**
 * Defines Thread Key Manager.
 */
class KeyManager : public InstanceLocator, private NonCopyable
{
public:
    /**
     * Defines bit-flag constants specifying how to handle key sequence update used in `KeySeqUpdateFlags`.
     */
    enum KeySeqUpdateFlag : uint8_t
    {
        kApplySwitchGuard    = (1 << 0), ///< Apply key switch guard check.
        kForceUpdate         = (0 << 0), ///< Ignore key switch guard check and forcibly update.
        kResetGuardTimer     = (1 << 1), ///< On key seq change, reset the guard timer.
        kGuardTimerUnchanged = (0 << 1), ///< On key seq change, leave guard timer unchanged.
    };

    /**
     * Represents a combination of `KeySeqUpdateFlag` bits.
     *
     * Used as input by `SetCurrentKeySequence()`.
     */
    typedef uint8_t KeySeqUpdateFlags;

    /**
     * Initializes the object.
     *
     * @param[in]  aInstance     A reference to the OpenThread instance.
     */
    explicit KeyManager(Instance &aInstance);

    /**
     * Initializes the `KeyManager`.
     *
     * This method is called after OpenThread `Instance` is fully initialized (from `Instance::AfterInit()`). This
     * ensures that all `Instance` components (including `KeyManager`) have been constructed and are safe to interact
     * with (e.g., to save a default key in `Crypto::Storage::KeyRefManager`).
     */
    void Init(void);

    /**
     * Starts KeyManager rotation timer and sets guard timer to initial value.
     */
    void Start(void);

    /**
     * Stops KeyManager timers.
     */
    void Stop(void);

    /**
     * Gets the Thread Network Key.
     *
     * @param[out] aNetworkKey   A reference to a `NetworkKey` to output the Thread Network Key.
     */
    void GetNetworkKey(NetworkKey &aNetworkKey) const;

    /**
     * Sets the Thread Network Key.
     *
     * @param[in]  aNetworkKey        A Thread Network Key.
     */
    void SetNetworkKey(const NetworkKey &aNetworkKey);

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    /**
     * Returns a Key Ref to Thread Network Key.
     *
     * @returns A key reference to the Thread Network Key.
     */
    NetworkKeyRef GetNetworkKeyRef(void) const { return mNetworkKeyRef; }

    /**
     * Sets the Thread Network Key using Key Reference.
     *
     * @param[in]  aKeyRef        Reference to Thread Network Key.
     */
    void SetNetworkKeyRef(NetworkKeyRef aKeyRef);
#endif

    /**
     * Indicates whether the PSKc is configured.
     *
     * A value of all zeros indicates that the PSKc is not configured.
     *
     * @retval TRUE  if the PSKc is configured.
     * @retval FALSE if the PSKc is not not configured.
     */
    bool IsPskcSet(void) const { return mIsPskcSet; }

    /**
     * Gets the PKSc.
     *
     * @param[out] aPskc  A reference to a `Pskc` to return the PSKc.
     */
    void GetPskc(Pskc &aPskc) const;

    /**
     * Sets the PSKc.
     *
     * @param[in]  aPskc    A reference to the PSKc.
     */
    void SetPskc(const Pskc &aPskc);

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    /**
     * Returns a Key Ref to PSKc.
     *
     * @returns A key reference to the PSKc.
     */
    const PskcRef &GetPskcRef(void) const { return mPskcRef; }

    /**
     * Sets the PSKc as a Key reference.
     *
     * @param[in]  aPskc    A reference to the PSKc.
     */
    void SetPskcRef(PskcRef aKeyRef);
#endif

    /**
     * Returns the current key sequence value.
     *
     * @returns The current key sequence value.
     */
    uint32_t GetCurrentKeySequence(void) const { return mKeySequence; }

    /**
     * Sets the current key sequence value.
     *
     * @param[in]  aKeySequence    The key sequence value.
     * @param[in]  aFlags          Specify behavior when updating the key sequence, i.e., whether or not to apply the
     *                             key switch guard or reset guard timer upon change.
     */
    void SetCurrentKeySequence(uint32_t aKeySequence, KeySeqUpdateFlags aFlags);

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    /**
     * Returns the current MAC key for TREL radio link.
     *
     * @returns The current TREL MAC key.
     */
    const Mac::KeyMaterial &GetCurrentTrelMacKey(void) const { return mTrelKey; }

    /**
     * Returns a temporary MAC key for TREL radio link computed from the given key sequence.
     *
     * @param[in]  aKeySequence  The key sequence value.
     *
     * @returns The temporary TREL MAC key.
     */
    const Mac::KeyMaterial &GetTemporaryTrelMacKey(uint32_t aKeySequence);
#endif

    /**
     * Returns the current MLE key Material.
     *
     * @returns The current MLE key.
     */
    const Mle::KeyMaterial &GetCurrentMleKey(void) const { return mMleKey; }

    /**
     * Returns a temporary MLE key Material computed from the given key sequence.
     *
     * @param[in]  aKeySequence  The key sequence value.
     *
     * @returns The temporary MLE key.
     */
    const Mle::KeyMaterial &GetTemporaryMleKey(uint32_t aKeySequence);

#if OPENTHREAD_CONFIG_RADIO_LINK_IEEE_802_15_4_ENABLE
    /**
     * Returns the current MAC Frame Counter value for 15.4 radio link.
     *
     * @returns The current MAC Frame Counter value.
     */
    uint32_t Get154MacFrameCounter(void) const { return mMacFrameCounters.Get154(); }
#endif

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    /**
     * Returns the current MAC Frame Counter value for TREL radio link.
     *
     * @returns The current MAC Frame Counter value for TREL radio link.
     */
    uint32_t GetTrelMacFrameCounter(void) const { return mMacFrameCounters.GetTrel(); }

    /**
     * Increments the current MAC Frame Counter value for TREL radio link.
     */
    void IncrementTrelMacFrameCounter(void);
#endif

    /**
     * Gets the maximum MAC Frame Counter among all supported radio links.
     *
     * @return The maximum MAC frame Counter among all supported radio links.
     */
    uint32_t GetMaximumMacFrameCounter(void) const { return mMacFrameCounters.GetMaximum(); }

    /**
     * Sets the current MAC Frame Counter value for all radio links.
     *
     * @param[in] aFrameCounter  The MAC Frame Counter value.
     * @param[in] aSetIfLarger   If `true`, set only if the new value @p aFrameCounter is larger than current value.
     *                           If `false`, set the new value independent of the current value.

     */
    void SetAllMacFrameCounters(uint32_t aFrameCounter, bool aSetIfLarger);

    /**
     * Sets the MAC Frame Counter value which is stored in non-volatile memory.
     *
     * @param[in]  aStoredMacFrameCounter  The stored MAC Frame Counter value.
     */
    void SetStoredMacFrameCounter(uint32_t aStoredMacFrameCounter) { mStoredMacFrameCounter = aStoredMacFrameCounter; }

    /**
     * Returns the current MLE Frame Counter value.
     *
     * @returns The current MLE Frame Counter value.
     */
    uint32_t GetMleFrameCounter(void) const { return mMleFrameCounter; }

    /**
     * Sets the current MLE Frame Counter value.
     *
     * @param[in]  aMleFrameCounter  The MLE Frame Counter value.
     */
    void SetMleFrameCounter(uint32_t aMleFrameCounter) { mMleFrameCounter = aMleFrameCounter; }

    /**
     * Sets the MLE Frame Counter value which is stored in non-volatile memory.
     *
     * @param[in]  aStoredMleFrameCounter  The stored MLE Frame Counter value.
     */
    void SetStoredMleFrameCounter(uint32_t aStoredMleFrameCounter) { mStoredMleFrameCounter = aStoredMleFrameCounter; }

    /**
     * Increments the current MLE Frame Counter value.
     */
    void IncrementMleFrameCounter(void);

    /**
     * Returns the KEK as `KekKeyMaterial`
     *
     * @returns The KEK as `KekKeyMaterial`.
     */
    const KekKeyMaterial &GetKek(void) const { return mKek; }

    /**
     * Indicates whether or not the KEK is set.
     *
     * @retval TRUE   If the KEK is set.
     * @retval FALSE  If the KEK is not set.
     */
    bool IsKekSet(void) const { return mIsKekSet; }

    /**
     * Retrieves the KEK as literal `Kek` key.
     *
     * @param[out] aKek  A reference to a `Kek` to output the retrieved KEK.
     */
    void ExtractKek(Kek &aKek) { mKek.ExtractKey(aKek); }

    /**
     * Sets the KEK.
     *
     * @param[in]  aKek  A KEK.
     */
    void SetKek(const Kek &aKek);

    /**
     * Sets the KEK.
     *
     * @param[in]  aKekBytes  A pointer to the KEK bytes.
     */
    void SetKek(const uint8_t *aKekBytes) { SetKek(*reinterpret_cast<const Kek *>(aKekBytes)); }

    /**
     * Clears the KEK.
     */
    void ClearKek(void);

    /**
     * Returns the current KEK Frame Counter value.
     *
     * @returns The current KEK Frame Counter value.
     */
    uint32_t GetKekFrameCounter(void) const { return mKekFrameCounter; }

    /**
     * Increments the current KEK Frame Counter value.
     */
    void IncrementKekFrameCounter(void) { mKekFrameCounter++; }

    /**
     * Returns the KeySwitchGuardTime.
     *
     * The KeySwitchGuardTime is the time interval during which key rotation procedure is prevented.
     *
     * @returns The KeySwitchGuardTime value in hours.
     */
    uint16_t GetKeySwitchGuardTime(void) const { return mKeySwitchGuardTime; }

    /**
     * Sets the KeySwitchGuardTime.
     *
     * The KeySwitchGuardTime is the time interval during which key rotation procedure is prevented.
     *
     * Intended for testing only. Changing the guard time will render device non-compliant with the Thread spec.
     *
     * @param[in]  aGuardTime  The KeySwitchGuardTime value in hours.
     */
    void SetKeySwitchGuardTime(uint16_t aGuardTime) { mKeySwitchGuardTime = aGuardTime; }

    /**
     * Returns the Security Policy.
     *
     * The Security Policy specifies Key Rotation Time and network administrator preferences
     * for which security-related operations are allowed or disallowed.
     *
     * @returns The SecurityPolicy.
     */
    const SecurityPolicy &GetSecurityPolicy(void) const { return mSecurityPolicy; }

    /**
     * Sets the Security Policy.
     *
     * The Security Policy specifies Key Rotation Time and network administrator preferences
     * for which security-related operations are allowed or disallowed.
     *
     * @param[in]  aSecurityPolicy  The Security Policy.
     */
    void SetSecurityPolicy(const SecurityPolicy &aSecurityPolicy);

    /**
     * Updates the MAC keys and MLE key.
     */
    void UpdateKeyMaterial(void);

    /**
     * Handles MAC frame counter changes (callback from `SubMac` for 15.4 security frame change).
     *
     * This is called to indicate the @p aMacFrameCounter value is now used.
     *
     * @param[in]  aMacFrameCounter     The 15.4 link MAC frame counter value.
     */
    void MacFrameCounterUsed(uint32_t aMacFrameCounter);

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    /**
     * Maximum number of PANs with keys, including the router's own PAN. At most `kMaxPans - 1` end-device PANs can be
     * listed, so every listed PAN has a radio key slot next to the router's own PAN.
     */
    static constexpr uint8_t kMaxPans = OPENTHREAD_CONFIG_MULTI_PAN_MAX_PANS;

    /**
     * Maximum number of end-device PANs in the PAN list (`kMaxPans - 1`, and at most `OT_MAX_PAN_IDS`).
     */
    static constexpr uint8_t kMaxListedPans = (kMaxPans - 1 < OT_MAX_PAN_IDS) ? (kMaxPans - 1) : OT_MAX_PAN_IDS;

    /**
     * Sets the Multi-PAN end-device PAN list and group mapping epoch (from the Operational Dataset).
     *
     * The Network Key of every listed PAN is derived from the network key (see `DerivePanKey()`). Group `g`
     * (1 ... `GetMaxGroupId()`) uses PAN `(g - 1 + epoch) mod count` of the list, so every node that has the same
     * dataset maps a group to the same PAN. On an FTD, a child whose group moves to another PAN (new list or epoch)
     * is moved with it, and a child whose group has no PAN in the new list is evicted.
     *
     * The list is truncated to `kMaxListedPans` entries. When the list or the epoch changes, the peer PAN table of
     * `Mac` (PANs seen on frames from joiners) is cleared.
     *
     * @param[in] aPanIds  The PAN list.
     * @param[in] aEpoch   The group mapping epoch.
     */
    void SetPanList(const otPanIdList &aPanIds, uint8_t aEpoch);

    /**
     * Gets the group mapping epoch.
     *
     * @returns The epoch.
     */
    uint8_t GetEpoch(void) const { return mEpoch; }

    /**
     * Gets the largest valid Group ID (the number of end-device PANs). Valid Group IDs are 1 ... this value.
     *
     * @returns The largest valid Group ID (zero if there is no PAN list).
     */
    uint8_t GetMaxGroupId(void) const { return mPanIdCount; }

    /**
     * Gets the PAN a group uses.
     *
     * @param[in]  aGroupId  The Group ID.
     * @param[out] aPanId    The group's PAN ID.
     *
     * @retval kErrorNone         Successfully found the PAN.
     * @retval kErrorInvalidArgs  @p aGroupId is not a valid Group ID.
     * @retval kErrorNotFound     The group's PAN is the router's own PAN (PAN0), which end devices never use.
     */
    Error GetPanIdForGroup(uint8_t aGroupId, Mac::PanId &aPanId) const;

    /**
     * Gets the group that uses a PAN.
     *
     * @param[in] aPanId  The PAN ID.
     *
     * @returns The Group ID, or `kUnboundGroupId` if @p aPanId is not an end-device PAN.
     */
    uint8_t GetGroupIdForPan(Mac::PanId aPanId) const;

    /**
     * Sets the key generation of a group, and derives the key of its PAN again if it changed.
     *
     * The key generation (`groupKeyGen`) comes from the group registry. Bumping it gives the group's PAN a new key.
     *
     * @param[in] aGroupId  The Group ID (1 ... `kMaxPans`).
     * @param[in] aGen      The key generation.
     */
    void SetGroupKeyGeneration(uint8_t aGroupId, uint8_t aGen);

    /**
     * Sets the key generation of every group at once, and derives the PAN keys again if any changed.
     *
     * @param[in] aGens  The key generations, indexed by Group ID (entry 0 is unused); `kMaxPans + 1` entries.
     */
    void SetGroupKeyGenerations(const uint8_t *aGens);

    /**
     * Gets the key generation of a group.
     *
     * @param[in] aGroupId  The Group ID.
     *
     * @returns The key generation (zero for an invalid Group ID).
     */
    uint8_t GetGroupKeyGeneration(uint8_t aGroupId) const;

    /**
     * Derives the Network Key of an end-device PAN.
     *
     * `PanKey = HKDF-SHA256(salt = "MultiPAN", IKM = network key, info = PAN ID (big-endian) || key generation)`,
     * truncated to 16 bytes. The key sequence is not part of it: an end device derives its MAC and MLE keys from this
     * key and the key sequence the standard way. Knowing a PAN key reveals neither the network key nor another PAN key.
     *
     * @param[in]  aNetworkKey  The network key (IKM).
     * @param[in]  aPanId       The PAN ID.
     * @param[in]  aGen         The key generation of the PAN.
     * @param[out] aPanKey      The derived PAN key.
     */
    static void DerivePanKey(const Crypto::Key &aNetworkKey, Mac::PanId aPanId, uint8_t aGen, NetworkKey &aPanKey);

    /**
     * Gets the number of PAN IDs in the Multi-PAN PAN ID list.
     *
     * @returns The number of PAN IDs.
     */
    uint8_t GetPanIdCount(void) const { return mPanIdCount; }

    /**
     * Gets a PAN ID from the Multi-PAN PAN ID list.
     *
     * @param[in] aIndex  The index (MUST be smaller than `GetPanIdCount()`).
     *
     * @returns The PAN ID at @p aIndex.
     */
    Mac::PanId GetPanIdAt(uint8_t aIndex) const { return mPanIds[aIndex]; }

    /**
     * Indicates whether a PAN ID is in the Multi-PAN PAN ID list.
     *
     * This uses the list cached from the dataset, so it is cheap enough for the frame receive path.
     *
     * @param[in] aPanId  The PAN ID.
     *
     * @retval TRUE   @p aPanId is in the list.
     * @retval FALSE  @p aPanId is not in the list.
     */
    bool IsPanIdInList(Mac::PanId aPanId) const;

    /**
     * Indicates whether a PAN ID is an end-device (group) PAN: in the Multi-PAN PAN ID list and not the router's own
     * PAN (PAN0).
     *
     * A frame on such a PAN can only come from a device holding that PAN's key, i.e. an end device that is allowed
     * nothing but the child role.
     *
     * @param[in] aPanId  The PAN ID.
     *
     * @retval TRUE   @p aPanId is an end-device PAN.
     * @retval FALSE  @p aPanId is not an end-device PAN.
     */
    bool IsEndDevicePan(Mac::PanId aPanId) const;

    /**
     * Gets the current MLE key for a PAN.
     *
     * The router's own PAN uses the current MLE key (`GetCurrentMleKey()`).
     *
     * @param[in] aPanId  The PAN ID.
     *
     * @returns A pointer to the MLE key, or `nullptr` if @p aPanId has no key.
     */
    const Mle::KeyMaterial *GetMleKeyForPanId(Mac::PanId aPanId) const;

    /**
     * Gets a temporary MLE key for a PAN, computed from the given key sequence.
     *
     * @param[in] aKeySequence  The key sequence value.
     * @param[in] aPanId        The PAN ID.
     *
     * @returns A pointer to the temporary MLE key, or `nullptr` if @p aPanId has no key.
     */
    const Mle::KeyMaterial *GetTemporaryMleKeyForPanId(uint32_t aKeySequence, Mac::PanId aPanId);

    /**
     * Derives the per-PAN MLE keys and the per-PAN MAC key map, and pushes the map to the radio.
     *
     * Unlike `UpdateKeyMaterial()`, this does not set the router's own MAC keys again (radios reset their MAC frame
     * counter when those are set).
     */
    void UpdatePanKeyMaterial(void);

    /**
     * Builds the PAN ID assignment pool from the PAN list and the router's own PAN ID / Network Key.
     *
     * The pool holds the listed PANs (in list order) with their derived keys. The router's own PAN (PAN0) is never
     * part of it: PAN0 and its Network Key are for infrastructure routers only. It MUST be built after all dataset
     * TLVs are applied, since it depends on the PAN ID and the list.
     */
    void BuildPanIdPool(void);

    /**
     * Gets the PAN ID assignment pool.
     *
     * @returns A pointer to the first pool entry.
     */
    const PanIdAssignment *GetPanIdPool(void) const { return mPanIdPool; }

    /**
     * Gets the number of entries in the PAN ID assignment pool.
     *
     * @returns The number of pool entries.
     */
    uint8_t GetPanIdPoolSize(void) const { return mPanIdPoolSize; }

    /**
     * Determines the PAN ID and Network Key an end device on a given PAN must find in a copy of an Active or Pending
     * Dataset (Multi-PAN).
     *
     * @param[in]     aDataset    The (router's own) Active or Pending Dataset being copied.
     * @param[in]     aIsPending  TRUE if @p aDataset is the Pending Dataset, FALSE if it is the Active one.
     * @param[in,out] aPanId      On input, the end device's current PAN. On output, its PAN in @p aDataset.
     * @param[out]    aKey        The Network Key of @p aPanId in @p aDataset.
     *
     * @retval kErrorNone      Successfully determined the PAN ID and the key.
     * @retval kErrorNotFound  @p aPanId is not an end-device PAN (or has no key).
     */
    Error GetEndDeviceDatasetPanAndKey(const MeshCoP::Dataset &aDataset,
                                       bool                    aIsPending,
                                       Mac::PanId             &aPanId,
                                       NetworkKey             &aKey) const;

    /**
     * Removes every Multi-PAN TLV from a Dataset (used for the per-PAN copies given to end devices).
     *
     * This removes the Multi-PAN Configuration TLV, and also a stale Multi-PAN PAN ID List TLV (type 242, no longer
     * used) if a stored Dataset still has one.
     *
     * @param[in,out] aDataset  The Dataset.
     */
    static void RemoveMultiPanTlvs(MeshCoP::Dataset &aDataset);

    /**
     * Replaces the credentials an end device must not hold in a Dataset copy (or Entrust) given to it.
     *
     * If the PSKc TLV is present, it is overwritten with a per-PAN decoy: `HKDF-SHA256(salt = "MultiPAN",
     * IKM = network key, info = "PSKc" || PAN ID (big-endian))`, truncated to the PSKc size. If the Security Policy
     * TLV is present, its Obtain-Network-Key bit is cleared. Use this for every Dataset copy or Entrust given to an
     * end device, so it neither learns the real PSKc nor can use it to obtain the network key.
     *
     * @param[in,out] aDataset  The Dataset (the per-PAN copy for an end device).
     * @param[in]     aPanId    The end device's PAN ID.
     *
     * @retval kErrorNone    Successfully updated the Dataset.
     * @retval kErrorParse   The Security Policy TLV in @p aDataset is not well-formed.
     * @retval kErrorNoBufs  Could not rewrite a TLV due to insufficient buffer space in @p aDataset.
     */
    Error ApplyEndDeviceCredentials(MeshCoP::Dataset &aDataset, Mac::PanId aPanId) const;
#endif // OPENTHREAD_CONFIG_MULTI_PAN_ENABLE

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    /**
     * Destroys all the volatile mac keys stored in PSA ITS.
     */
    void DestroyTemporaryKeys(void);

    /**
     * Destroys all the persistent keys stored in PSA ITS.
     */
    void DestroyPersistentKeys(void);
#endif

private:
    static constexpr uint16_t kDefaultKeySwitchGuardTime    = 624; // ~ 93% of 672 (default key rotation time)
    static constexpr uint32_t kKeySwitchGuardTimePercentage = 93;  // Percentage of key rotation time.

    static_assert(kDefaultKeySwitchGuardTime ==
                      SecurityPolicy::kDefaultKeyRotationTime * kKeySwitchGuardTimePercentage / 100,
                  "Default key switch guard time value is not correct");

    OT_TOOL_PACKED_BEGIN
    struct Keys
    {
        Mle::Key mMleKey;
        Mac::Key mMacKey;
    } OT_TOOL_PACKED_END;

    union HashKeys
    {
        Crypto::HmacSha256::Hash mHash;
        Keys                     mKeys;

        const Mle::Key &GetMleKey(void) const { return mKeys.mMleKey; }
        const Mac::Key &GetMacKey(void) const { return mKeys.mMacKey; }
    };

    void ComputeKeys(uint32_t aKeySequence, HashKeys &aHashKeys) const;

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    void    ComputeKeys(const NetworkKey &aNetworkKey, uint32_t aKeySequence, HashKeys &aHashKeys) const;
    uint8_t GetNumKeyedPans(void) const;
    int16_t FindKeyedPanIndex(Mac::PanId aPanId) const;
    void    DerivePanKeys(void);
    void    GetNetworkKeyAsCryptoKey(Crypto::Key &aKey) const;
    uint8_t GetGroupIdForIndex(uint8_t aIndex) const;
#if OPENTHREAD_FTD
    void MoveChildrenToNewPanList(const Mac::PanId *aOldPanIds, uint8_t aOldCount, uint8_t aOldEpoch);
#endif
#endif

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    void ComputeTrelKey(uint32_t aKeySequence, Mac::Key &aKey) const;
#endif

    void ResetKeyRotationTimer(void);
    void HandleKeyRotationTimer(void);
    void CheckForKeyRotation(void);

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    void StoreNetworkKey(const NetworkKey &aNetworkKey, bool aOverWriteExisting);
    void StorePskc(const Pskc &aPskc);
#endif

    void ResetFrameCounters(void);

    using RotationTimer = TimerMilliIn<KeyManager, &KeyManager::HandleKeyRotationTimer>;

    static const uint8_t kThreadString[];

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    static const uint8_t kHkdfExtractSaltString[];
    static const uint8_t kTrelInfoString[];
#endif

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    NetworkKeyRef mNetworkKeyRef;
#else
    NetworkKey mNetworkKey;
#endif

    uint32_t         mKeySequence;
    Mle::KeyMaterial mMleKey;
    Mle::KeyMaterial mTemporaryMleKey;

#if OPENTHREAD_CONFIG_MULTI_PAN_ENABLE
    // Multi-PAN: end-device PAN list from the dataset. `mPanKeys[i]` is the key of `mPanIds[i]`, derived from the
    // network key and the key generation of the group using it (`DerivePanKeys()`). The router's own PAN always uses
    // `mNetworkKey`.
    uint8_t          mPanIdCount;
    uint8_t          mEpoch;
    Mac::PanId       mPanIds[kMaxPans];
    uint8_t          mGroupKeyGens[kMaxPans + 1]; // Indexed by Group ID (1 ... kMaxPans).
    NetworkKey       mPanKeys[kMaxPans];
    Mle::KeyMaterial mPanMleKeys[kMaxPans];

    // Pool of PANs handed out to end devices: the listed PANs only (never the router's own PAN).
    PanIdAssignment mPanIdPool[kMaxPans];
    uint8_t         mPanIdPoolSize;
#endif

#if OPENTHREAD_CONFIG_RADIO_LINK_TREL_ENABLE
    Mac::KeyMaterial mTrelKey;
    Mac::KeyMaterial mTemporaryTrelKey;
#endif

    Mac::LinkFrameCounters mMacFrameCounters;
    uint32_t               mMleFrameCounter;
    uint32_t               mStoredMacFrameCounter;
    uint32_t               mStoredMleFrameCounter;

    uint16_t      mHoursSinceKeyRotation;
    uint16_t      mKeySwitchGuardTime;
    uint16_t      mKeySwitchGuardTimer;
    RotationTimer mKeyRotationTimer;

#if OPENTHREAD_CONFIG_PLATFORM_KEY_REFERENCES_ENABLE
    PskcRef mPskcRef;
#else
    Pskc mPskc;
#endif

    KekKeyMaterial mKek;
    uint32_t       mKekFrameCounter;

    SecurityPolicy mSecurityPolicy;
    bool           mIsPskcSet : 1;
    bool           mIsKekSet : 1;
};

/**
 * @}
 */

DefineCoreType(otSecurityPolicy, SecurityPolicy);
DefineCoreType(otNetworkKey, NetworkKey);
DefineCoreType(otPskc, Pskc);

} // namespace ot

#endif // OT_CORE_THREAD_KEY_MANAGER_HPP_
