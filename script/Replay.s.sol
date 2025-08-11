// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.10; // Use a version compatible with the target contract if needed

import "forge-std/Script.sol";

// Use the Gnosis Safe interface or relevant parts if needed,
// otherwise just target the address directly.
interface IProxy {
    function executeTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes calldata signatures
    ) external returns (bool success);
}

contract ReplayScript is Script {
    address constant TARGET_PROXY = 0x1Db92e2EeBC8E0c075a02BeA49a2935BcD2dFCF4;
    address constant SENDER = 0x0fa09C3A328792253f8dee7116848723b72a6d2e;

    // Parameters matching the cast send command
    address to = 0x96221423681A6d52E184D440a8eFCEbB105C7242;
    uint256 value = 0;
    bytes data = hex"a9059cbb000000000000000000000000bdd077f651ebe7f7b3ce16fe5f2b025be29695160000000000000000000000000000000000000000000000000000000000000000";
    uint8 operation = 1; // DelegateCall
    uint256 safeTxGas = 45746;
    uint256 baseGas = 0;
    uint256 gasPrice = 0;
    address gasToken = address(0);
    address payable refundReceiver = payable(address(0));
    bytes signatures = hex"d0afef78a52fd504479dc2af3dc401334762cbd05609c7ac18db9ec5abf4a07a5cc09fc86efd3489707b89b0c729faed616459189cb50084f208d03b201b001f1f0f62ad358d6b319d3c1221d44456080068fe02ae5b1a39b4afb1e6721ca7f9903ac523a801533f265231cd35fc2dfddc3bd9a9563b51315cf9d5ff23dc6d2c221fdf9e4b878877a8dbeee951a4a31ddbf1d3b71e127d5eda44b4730030114baba52e06dd23da37cd2a07a6e84f9950db867374a0f77558f42adf4409bfd569673c1f";


    function run() external {
        vm.startPrank(SENDER); // Impersonate the sender

        // Construct the calldata for the execTransaction call
        bytes memory callData = abi.encodeWithSelector(
            IProxy.executeTransaction.selector,
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures
        );

        // Execute the call directly - this allows debugging
         (bool success, ) = TARGET_PROXY.call(callData);
         require(success, "Proxy execution failed");

        // OR call the interface if you prefer (ensure proxy has the correct interface)
        // IProxy(TARGET_PROXY).executeTransaction(
        //     to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures
        // );

        vm.stopPrank();
    }
}