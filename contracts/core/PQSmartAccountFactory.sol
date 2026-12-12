// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PQSmartAccount} from "./PQSmartAccount.sol";

/**
 * @title PQSmartAccountFactory
 * @notice Deterministic CREATE2 factory for deploying PQSmartAccount instances.
 */
contract PQSmartAccountFactory {
    address public immutable entryPoint;
    address public immutable frameRouter;

    event AccountCreated(address indexed account, address indexed verifier, bytes32 pubKeyHash, bytes32 salt);

    constructor(address _entryPoint, address _frameRouter) {
        entryPoint = _entryPoint;
        frameRouter = _frameRouter;
    }

    function createAccount(
        address verifier,
        bytes calldata publicKey,
        bytes32 salt
    ) external returns (PQSmartAccount account) {
        bytes32 combinedSalt = keccak256(abi.encodePacked(verifier, publicKey, salt));
        address predicted = computeAddress(verifier, publicKey, salt);
        if (predicted.code.length > 0) {
            return PQSmartAccount(payable(predicted));
        }

        account = new PQSmartAccount{salt: combinedSalt}();
        account.initialize(verifier, publicKey, entryPoint, frameRouter);
        emit AccountCreated(address(account), verifier, keccak256(publicKey), salt);
    }

    function computeAddress(
        address verifier,
        bytes calldata publicKey,
        bytes32 salt
    ) public view returns (address) {
        bytes32 combinedSalt = keccak256(abi.encodePacked(verifier, publicKey, salt));
        bytes32 initCodeHash = keccak256(type(PQSmartAccount).creationCode);
        return address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(bytes1(0xff), address(this), combinedSalt, initCodeHash)
                    )
                )
            )
        );
    }
}
