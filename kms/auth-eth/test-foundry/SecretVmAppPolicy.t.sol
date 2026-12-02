// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.22;

import "forge-std/Test.sol";
import "../contracts/SecretVmAppPolicy.sol";

contract SecretVmAppPolicyTest is Test {
    SecretVmAppPolicy policy;
    address owner = address(0xA11CE);
    address other = address(0xB0B);

    event Approved(SecretVmAppPolicy.Kind indexed kind, bytes32 indexed valueHash, bytes preimage, uint64 version);
    event Revoked(SecretVmAppPolicy.Kind indexed kind, bytes32 indexed valueHash, uint64 version);

    function setUp() public {
        policy = new SecretVmAppPolicy(owner, _flags(true, true, false, true, false));
    }

    // ---------------- helpers ----------------

    function _flags(bool a, bool b, bool c, bool d, bool e) internal pure returns (SecretVmAppPolicy.Flags memory) {
        return SecretVmAppPolicy.Flags(a, b, c, d, e);
    }

    function _mr(uint8 seed) internal pure returns (bytes memory m) {
        m = new bytes(48);
        for (uint256 i = 0; i < 48; i++) m[i] = bytes1(uint8(seed + i));
    }

    function _image(uint8 seed) internal pure returns (bytes memory) {
        return abi.encode(_mr(seed), _mr(seed + 1), keccak256(abi.encode(seed)));
    }

    function _hostPlatform() internal pure returns (bytes memory) {
        uint8[16] memory comps;
        for (uint8 i = 0; i < 16; i++) comps[i] = i + 1;
        return abi.encode(_mr(7), bytes16(uint128(0x0105)), bytes6(0x00906ED50000), comps, uint16(13));
    }

    function _approve(SecretVmAppPolicy.Kind k, bytes memory p) internal {
        vm.prank(owner);
        policy.approve(k, p);
    }

    // ---------------- ownership ----------------

    function test_ownerAndInitialFlags() public view {
        assertEq(policy.owner(), owner);
        (bool tcb, bool hp, bool ha, bool gpu, bool gha) = policy.flags();
        assertTrue(tcb && hp && gpu);
        assertFalse(ha || gha);
        assertEq(policy.policyVersion(), 0);
    }

    function test_onlyOwnerCanChangePolicy() public {
        bytes memory p = abi.encode(keccak256("compose"), bytes32(0));
        vm.startPrank(other);
        vm.expectRevert();
        policy.approve(SecretVmAppPolicy.Kind.COMPOSE, p);
        vm.expectRevert();
        policy.revoke(SecretVmAppPolicy.Kind.COMPOSE, keccak256(p));
        vm.expectRevert();
        policy.setFlags(_flags(false, false, false, false, false));
        vm.stopPrank();
    }

    function test_twoStepOwnershipTransfer() public {
        vm.prank(owner);
        policy.transferOwnership(other);
        assertEq(policy.owner(), owner);
        vm.prank(other);
        policy.acceptOwnership();
        assertEq(policy.owner(), other);
    }

    // ---------------- approve / revoke ----------------

    function test_approveEachKind() public {
        bytes[7] memory ps = [
            abi.encode(keccak256("compose"), bytes32(0)),
            _image(1),
            abi.encode(_mr(3), _mr(4)),
            _hostPlatform(),
            abi.encode(keccak256("ppid")),
            abi.encode("NVIDIA B200", "580.95.05", "97.00.88.00.01"),
            abi.encode("631119911438755891804176335877579570638922899920")
        ];
        for (uint8 k = 0; k < 7; k++) {
            _approve(SecretVmAppPolicy.Kind(k), ps[k]);
            assertTrue(policy.isAllowed(SecretVmAppPolicy.Kind(k), keccak256(ps[k])));
        }
        assertEq(policy.policyVersion(), 7);
    }

    function test_approveEmitsPreimageAndVersion() public {
        bytes memory p = _image(9);
        vm.expectEmit(true, true, false, true, address(policy));
        emit Approved(SecretVmAppPolicy.Kind.IMAGE, keccak256(p), p, 1);
        _approve(SecretVmAppPolicy.Kind.IMAGE, p);
    }

    function test_kindsAreSeparateNamespaces() public {
        bytes memory p = abi.encode(keccak256("same"));
        _approve(SecretVmAppPolicy.Kind.HOST, p);
        assertFalse(policy.isAllowed(SecretVmAppPolicy.Kind.COMPOSE, keccak256(p)));
    }

    function test_doubleApproveReverts() public {
        bytes memory p = _image(1);
        _approve(SecretVmAppPolicy.Kind.IMAGE, p);
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(SecretVmAppPolicy.AlreadyApproved.selector, SecretVmAppPolicy.Kind.IMAGE, keccak256(p))
        );
        policy.approve(SecretVmAppPolicy.Kind.IMAGE, p);
    }

    function test_oldAndNewCoexistThenRevokeAndRollback() public {
        bytes memory oldImg = _image(1);
        bytes memory newImg = _image(2);
        _approve(SecretVmAppPolicy.Kind.IMAGE, oldImg);
        _approve(SecretVmAppPolicy.Kind.IMAGE, newImg);
        assertTrue(policy.isAllowed(SecretVmAppPolicy.Kind.IMAGE, keccak256(oldImg)));
        assertTrue(policy.isAllowed(SecretVmAppPolicy.Kind.IMAGE, keccak256(newImg)));

        vm.expectEmit(true, true, false, true, address(policy));
        emit Revoked(SecretVmAppPolicy.Kind.IMAGE, keccak256(oldImg), 3);
        vm.prank(owner);
        policy.revoke(SecretVmAppPolicy.Kind.IMAGE, keccak256(oldImg));
        assertFalse(policy.isAllowed(SecretVmAppPolicy.Kind.IMAGE, keccak256(oldImg)));

        // rollback = approve the old entry again
        _approve(SecretVmAppPolicy.Kind.IMAGE, oldImg);
        assertTrue(policy.isAllowed(SecretVmAppPolicy.Kind.IMAGE, keccak256(oldImg)));
        assertEq(policy.policyVersion(), 4);
    }

    function test_revokeUnknownReverts() public {
        vm.prank(owner);
        vm.expectRevert(
            abi.encodeWithSelector(SecretVmAppPolicy.NotApproved.selector, SecretVmAppPolicy.Kind.COMPOSE, bytes32(uint256(1)))
        );
        policy.revoke(SecretVmAppPolicy.Kind.COMPOSE, bytes32(uint256(1)));
    }

    function test_batchIsOneVersion() public {
        SecretVmAppPolicy.Kind[] memory ks = new SecretVmAppPolicy.Kind[](2);
        bytes[] memory ps = new bytes[](2);
        ks[0] = SecretVmAppPolicy.Kind.IMAGE;
        ps[0] = _image(5);
        ks[1] = SecretVmAppPolicy.Kind.GPU_PROFILE;
        ps[1] = abi.encode("NVIDIA B200", "580.95.05", "97.00.88.00.01");
        vm.prank(owner);
        policy.approveBatch(ks, ps);
        assertEq(policy.policyVersion(), 1);
        assertTrue(policy.isAllowed(ks[0], keccak256(ps[0])));
        assertTrue(policy.isAllowed(ks[1], keccak256(ps[1])));
    }

    function test_batchIsAtomic() public {
        SecretVmAppPolicy.Kind[] memory ks = new SecretVmAppPolicy.Kind[](2);
        bytes[] memory ps = new bytes[](2);
        ks[0] = SecretVmAppPolicy.Kind.IMAGE;
        ps[0] = _image(5);
        ks[1] = SecretVmAppPolicy.Kind.GUEST_PLATFORM;
        ps[1] = abi.encode(_mr(1), new bytes(47)); // invalid
        vm.prank(owner);
        vm.expectRevert();
        policy.approveBatch(ks, ps);
        assertFalse(policy.isAllowed(ks[0], keccak256(ps[0])));
        assertEq(policy.policyVersion(), 0);
    }

    function test_batchLengthMismatch() public {
        vm.prank(owner);
        vm.expectRevert(SecretVmAppPolicy.LengthMismatch.selector);
        policy.approveBatch(new SecretVmAppPolicy.Kind[](1), new bytes[](0));
    }

    function test_setFlagsBumpsVersion() public {
        vm.prank(owner);
        policy.setFlags(_flags(false, false, true, false, true));
        (, , bool ha, , bool gha) = policy.flags();
        assertTrue(ha && gha);
        assertEq(policy.policyVersion(), 1);
    }

    // ---------------- preimage validation ----------------

    function _expectInvalid(SecretVmAppPolicy.Kind k, bytes memory p) internal {
        vm.prank(owner);
        vm.expectRevert();
        policy.approve(k, p);
    }

    function test_rejectsBadMeasurementLengths() public {
        _expectInvalid(SecretVmAppPolicy.Kind.IMAGE, abi.encode(new bytes(32), _mr(1), keccak256("r")));
        _expectInvalid(SecretVmAppPolicy.Kind.GUEST_PLATFORM, abi.encode(_mr(1), new bytes(49)));
        uint8[16] memory comps;
        _expectInvalid(
            SecretVmAppPolicy.Kind.HOST_PLATFORM,
            abi.encode(new bytes(32), bytes16(0), bytes6(0x00906ED50000), comps, uint16(0))
        );
    }

    function test_rejectsZeroAndEmptyValues() public {
        _expectInvalid(SecretVmAppPolicy.Kind.COMPOSE, abi.encode(bytes32(0), keccak256("files")));
        _expectInvalid(SecretVmAppPolicy.Kind.HOST, abi.encode(bytes32(0)));
        _expectInvalid(SecretVmAppPolicy.Kind.IMAGE, abi.encode(_mr(1), _mr(2), bytes32(0)));
        _expectInvalid(SecretVmAppPolicy.Kind.GPU_PROFILE, abi.encode("NVIDIA B200", "", "97.00"));
        _expectInvalid(SecretVmAppPolicy.Kind.GPU_HOST, abi.encode(""));
        uint8[16] memory comps;
        _expectInvalid(SecretVmAppPolicy.Kind.HOST_PLATFORM, abi.encode(_mr(1), bytes16(0), bytes6(0), comps, uint16(0)));
    }

    function test_rejectsMalformedAndTrailingBytes() public {
        _expectInvalid(SecretVmAppPolicy.Kind.COMPOSE, hex"1234");
        _expectInvalid(SecretVmAppPolicy.Kind.COMPOSE, abi.encodePacked(abi.encode(keccak256("c"), bytes32(0)), uint256(1)));
        _expectInvalid(SecretVmAppPolicy.Kind.COMPOSE, abi.encode(keccak256("c"))); // old single-field form
        _expectInvalid(SecretVmAppPolicy.Kind.GUEST_PLATFORM, abi.encodePacked(abi.encode(_mr(1), _mr(2)), bytes32(0)));
    }

    // ---------------- DstackKms compatibility ----------------

    function test_isAppAllowedChecksComposeOnly() public {
        bytes32 compose = keccak256("compose");
        IAppAuth.AppBootInfo memory info;
        info.composeHash = compose;
        (bool ok, string memory reason) = policy.isAppAllowed(info);
        assertFalse(ok);
        assertEq(reason, "Compose hash not allowed");

        // An entry with docker-files does not satisfy the compose-only check.
        _approve(SecretVmAppPolicy.Kind.COMPOSE, abi.encode(compose, keccak256("files")));
        (ok, ) = policy.isAppAllowed(info);
        assertFalse(ok);

        _approve(SecretVmAppPolicy.Kind.COMPOSE, abi.encode(compose, bytes32(0)));
        (ok, ) = policy.isAppAllowed(info);
        assertTrue(ok);
    }

    function test_composeAndDockerFilesAreOneEntry() public {
        bytes32 compose = keccak256("compose");
        bytes memory withFiles = abi.encode(compose, keccak256("files-v1"));
        _approve(SecretVmAppPolicy.Kind.COMPOSE, withFiles);
        assertTrue(policy.isAllowed(SecretVmAppPolicy.Kind.COMPOSE, keccak256(withFiles)));
        // Same compose, other docker-files: a different, unapproved entry.
        assertFalse(policy.isAllowed(SecretVmAppPolicy.Kind.COMPOSE, keccak256(abi.encode(compose, keccak256("files-v2")))));
        // Same compose without docker-files: also a different entry.
        assertFalse(policy.isAllowed(SecretVmAppPolicy.Kind.COMPOSE, keccak256(abi.encode(compose, bytes32(0)))));
    }

    function test_supportsIAppAuth() public view {
        assertTrue(policy.supportsInterface(type(IAppAuth).interfaceId));
        assertTrue(policy.supportsInterface(0x01ffc9a7)); // ERC165
    }

    function test_valueHashOfMatchesKeccak() public view {
        bytes memory p = _image(3);
        assertEq(policy.valueHashOf(p), keccak256(p));
    }
}
