// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title  AnubisBotForwarder —— 可选：CREATE2 专属收款地址转发子合约（备选模板，部署前须审计）
 *
 * 仅当以后需要「每个用户 / 每个订单一个专属转账地址」时才使用。
 *  - TREASURY 为 immutable，写死为离线主收款钱包；
 *  - 任何人都可以调用 flush()，但代币只能被转到 TREASURY，无法转到其他地址；
 *    即使触发用的 Gas 钱包或服务器失守，资金也不可能被转去陌生地址；
 *  - 无 owner、不可升级；不接收也不转发原生币以外的权限。
 *  - 工厂合约用 CREATE2 按 salt = keccak256(userId 或 orderId) 计算并部署该地址，
 *    用户可先向计算出的地址转账，之后再部署并 flush。
 */
contract AnubisBotForwarder {
    address public immutable TREASURY;

    event Flushed(address indexed token, uint256 amount);

    error ZeroAddress();
    error NothingToFlush();
    error CallFailed();

    constructor(address treasury_) {
        if (treasury_ == address(0)) revert ZeroAddress();
        TREASURY = treasury_;
    }

    /// @notice 把本地址持有的 token 全部转到 TREASURY（目标地址不可指定）
    function flush(address token) external {
        uint256 bal = _balanceOf(token, address(this));
        if (bal == 0) revert NothingToFlush();
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(0xa9059cbb, TREASURY, bal) // transfer(address,uint256)
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert CallFailed();
        emit Flushed(token, bal);
    }

    function _balanceOf(address token, address who) private view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(0x70a08231, who));
        if (!ok || data.length < 32) revert CallFailed();
        return abi.decode(data, (uint256));
    }
}
