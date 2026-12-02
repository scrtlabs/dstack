// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.22;

import "./IAppAuth.sol";
import "@openzeppelin/contracts/access/Ownable2Step.sol";
import "@openzeppelin/contracts/utils/introspection/ERC165.sol";

/// @title SecretVmAppPolicy
/// @notice Customer-owned key-release policy for one SecretVM app (Nebius PoC).
///         The contract's address is the app id. It only stores approved
///         values and flags; the KMS policy engine holds the logic.
/// @dev Not upgradeable: neither the vendor nor the host operator can change
///      the logic or the data. Each approved value is stored as
///      keccak256(preimage), where the preimage is the ABI encoding of the
///      values for its kind (see `_validate`). The policy engine computes the
///      same hash from the evidence and calls `isAllowed`.
contract SecretVmAppPolicy is Ownable2Step, ERC165, IAppAuth {
    enum Kind {
        COMPOSE,        // abi.encode(bytes32 composeHash, bytes32 dockerFilesHash); dockerFilesHash = 0: no docker-files
        IMAGE,          // abi.encode(bytes rtmr1, bytes rtmr2, bytes32 rootfsHash)
        GUEST_PLATFORM, // abi.encode(bytes mrtd, bytes rtmr0)
        HOST_PLATFORM,  // abi.encode(bytes mrSeam, bytes16 teeTcbSvn, bytes6 fmspc, uint8[16] tcbComponents, uint16 pceSvn)
        HOST,           // abi.encode(bytes32 deviceId)
        GPU_PROFILE,    // abi.encode(string hwmodel, string driverVersion, string vbiosVersion)
        GPU_HOST        // abi.encode(string ueid)
    }

    struct Flags {
        bool requireTcbUpToDate;      // tcb_status must be UpToDate
        bool enforceHostPlatform;     // check HOST_PLATFORM
        bool enforceHostAllowlist;    // check HOST
        bool requireGpu;              // no GPU evidence is a deny
        bool enforceGpuHostAllowlist; // check GPU_HOST
    }

    /// TDX measurement registers are SHA-384.
    uint256 private constant MR_LEN = 48;

    mapping(Kind => mapping(bytes32 => bool)) public allowed;
    Flags public flags;
    /// Incremented once per transaction that changes the policy.
    uint64 public policyVersion;

    event Approved(Kind indexed kind, bytes32 indexed valueHash, bytes preimage, uint64 version);
    event Revoked(Kind indexed kind, bytes32 indexed valueHash, uint64 version);
    event FlagsChanged(Flags oldFlags, Flags newFlags, uint64 version);

    error AlreadyApproved(Kind kind, bytes32 valueHash);
    error NotApproved(Kind kind, bytes32 valueHash);
    error InvalidPreimage(Kind kind, string reason);
    error LengthMismatch();

    constructor(address initialOwner, Flags memory initialFlags) Ownable(initialOwner) {
        flags = initialFlags;
        emit FlagsChanged(Flags(false, false, false, false, false), initialFlags, 0);
    }

    // ------------------------------------------------------------------
    // Owner actions
    // ------------------------------------------------------------------

    function approve(Kind kind, bytes calldata preimage) external onlyOwner {
        uint64 version = ++policyVersion;
        _approve(kind, preimage, version);
    }

    /// @notice Approve several values in one policy version, e.g. a new image
    ///         together with its GPU profile.
    function approveBatch(Kind[] calldata kinds, bytes[] calldata preimages) external onlyOwner {
        if (kinds.length != preimages.length || kinds.length == 0) revert LengthMismatch();
        uint64 version = ++policyVersion;
        for (uint256 i = 0; i < kinds.length; i++) {
            _approve(kinds[i], preimages[i], version);
        }
    }

    function revoke(Kind kind, bytes32 valueHash) external onlyOwner {
        if (!allowed[kind][valueHash]) revert NotApproved(kind, valueHash);
        allowed[kind][valueHash] = false;
        uint64 version = ++policyVersion;
        emit Revoked(kind, valueHash, version);
    }

    function setFlags(Flags calldata newFlags) external onlyOwner {
        Flags memory old = flags;
        flags = newFlags;
        uint64 version = ++policyVersion;
        emit FlagsChanged(old, newFlags, version);
    }

    // ------------------------------------------------------------------
    // Reads
    // ------------------------------------------------------------------

    function isAllowed(Kind kind, bytes32 valueHash) external view returns (bool) {
        return allowed[kind][valueHash];
    }

    /// @notice Hash of a preimage, as stored. Lets tools compute the key
    ///         without re-implementing the encoding.
    function valueHashOf(bytes calldata preimage) external pure returns (bytes32) {
        return keccak256(preimage);
    }

    /// @notice `IAppAuth` is implemented so the contract can be registered in
    ///         `DstackKms`, but it always denies. The stock boot check sees
    ///         only the compose and OS image hashes; keys for this app are
    ///         released only through the SecretVM policy engine, which checks
    ///         the image, platforms and docker-files as well.
    function isAppAllowed(AppBootInfo calldata)
        external
        pure
        override
        returns (bool isAllowed_, string memory reason)
    {
        return (false, "SecretVmAppPolicy: use the SecretVM policy engine");
    }

    function supportsInterface(bytes4 interfaceId) public view virtual override(ERC165, IERC165) returns (bool) {
        return interfaceId == type(IAppAuth).interfaceId || super.supportsInterface(interfaceId);
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    function _approve(Kind kind, bytes calldata preimage, uint64 version) internal {
        _validate(kind, preimage);
        bytes32 h = keccak256(preimage);
        if (allowed[kind][h]) revert AlreadyApproved(kind, h);
        allowed[kind][h] = true;
        emit Approved(kind, h, preimage, version);
    }

    /// @dev Rejects preimages that cannot match any real evidence, so a typo
    ///      fails at approval time instead of silently never matching.
    ///      abi.decode reverts on malformed encodings; the re-encoding check
    ///      rejects trailing or non-canonical bytes.
    function _validate(Kind kind, bytes calldata p) internal pure {
        if (kind == Kind.COMPOSE) {
            // The docker-files archive is measured into RTMR3 next to the
            // compose file and changes what the app runs, so it is approved
            // together with it.
            (bytes32 compose, bytes32 dockerFiles) = abi.decode(p, (bytes32, bytes32));
            if (compose == bytes32(0)) revert InvalidPreimage(kind, "zero compose hash");
            _canonical(kind, p, abi.encode(compose, dockerFiles));
        } else if (kind == Kind.HOST) {
            bytes32 v = abi.decode(p, (bytes32));
            if (v == bytes32(0)) revert InvalidPreimage(kind, "zero value");
            _canonical(kind, p, abi.encode(v));
        } else if (kind == Kind.IMAGE) {
            (bytes memory rtmr1, bytes memory rtmr2, bytes32 rootfs) = abi.decode(p, (bytes, bytes, bytes32));
            if (rtmr1.length != MR_LEN || rtmr2.length != MR_LEN) revert InvalidPreimage(kind, "RTMR must be 48 bytes");
            if (rootfs == bytes32(0)) revert InvalidPreimage(kind, "zero rootfs hash");
            _canonical(kind, p, abi.encode(rtmr1, rtmr2, rootfs));
        } else if (kind == Kind.GUEST_PLATFORM) {
            (bytes memory mrtd, bytes memory rtmr0) = abi.decode(p, (bytes, bytes));
            if (mrtd.length != MR_LEN || rtmr0.length != MR_LEN) revert InvalidPreimage(kind, "MRTD/RTMR0 must be 48 bytes");
            _canonical(kind, p, abi.encode(mrtd, rtmr0));
        } else if (kind == Kind.HOST_PLATFORM) {
            (bytes memory mrSeam, bytes16 teeTcbSvn, bytes6 fmspc, uint8[16] memory comps, uint16 pceSvn) =
                abi.decode(p, (bytes, bytes16, bytes6, uint8[16], uint16));
            if (mrSeam.length != MR_LEN) revert InvalidPreimage(kind, "MRSEAM must be 48 bytes");
            if (fmspc == bytes6(0)) revert InvalidPreimage(kind, "zero FMSPC");
            _canonical(kind, p, abi.encode(mrSeam, teeTcbSvn, fmspc, comps, pceSvn));
        } else if (kind == Kind.GPU_PROFILE) {
            (string memory model, string memory driver, string memory vbios) = abi.decode(p, (string, string, string));
            if (bytes(model).length == 0 || bytes(driver).length == 0 || bytes(vbios).length == 0) {
                revert InvalidPreimage(kind, "empty field");
            }
            _canonical(kind, p, abi.encode(model, driver, vbios));
        } else {
            // GPU_HOST
            string memory ueid = abi.decode(p, (string));
            if (bytes(ueid).length == 0) revert InvalidPreimage(kind, "empty UEID");
            _canonical(kind, p, abi.encode(ueid));
        }
    }

    function _canonical(Kind kind, bytes calldata p, bytes memory reencoded) private pure {
        if (keccak256(p) != keccak256(reencoded)) revert InvalidPreimage(kind, "non-canonical encoding");
    }
}
