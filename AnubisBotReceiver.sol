// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title  AnubisBotReceiver —— Anubis Bot 轻量收款合约（模板，部署前须审计）
 * @notice Anubis Bot 是独立第三方自动化工具，与 Anubis 官方无关。
 *
 * 设计（2026-12-21 19:26 UTC+8）：原为四条支付通道
 *   Polygon DAI / Anubis 链 DAI / BSC USDT / Polygon USDT
 *
 * 变更（2026-12-22）：下架 BSC USDT 与 Polygon USDT，
 *   仅保留两条 DAI 通道：Polygon DAI / Anubis 链 DAI
 *   各部署一份本合约。轻量收款合约、20% T+3 返佣结算、
 *   首月 9.9 DAI / 次月起 19.9 DAI 定价均迁移到仅 DAI 双通道。
 *
 * 安全要点：
 *  - TREASURY 为 immutable，部署时写死为离线主收款钱包，之后任何人都无法修改；
 *  - 无 owner、无管理员、不可升级、没有提款 / 暂停 / 改参数函数；
 *  - 一步直达：用户调用 pay()，代币经 transferFrom 直接从付款人转到 TREASURY，
 *    合约自身不留存资金，因此不需要任何二次归集（sweep）；
 *  - 服务器零私钥：后台只通过只读 RPC 读取 Paid 事件对账；
 *  - 仅接受部署时写死的白名单稳定币；
 *  - 兼容不返回 bool 的 ERC-20 代币。
 *
 * 使用：付款人先对代币调用 approve(receiver, amount)，再调用 pay(orderId, token, amount)。
 */
contract AnubisBotReceiver {
    /// @notice 离线主收款钱包（部署时写死，不可更改）
    address public immutable TREASURY;

    mapping(address => bool) public acceptedToken;
    address[] private _tokens;

    /// @notice 订单号是否已支付（防止同一订单重复记账）
    mapping(bytes32 => bool) public orderPaid;

    event Paid(
        bytes32 indexed orderId,
        address indexed payer,
        address indexed token,
        uint256 amount,
        uint256 timestamp
    );

    error ZeroAddress();
    error NoTokens();
    error TokenNotAccepted(address token);
    error ZeroAmount();
    error OrderAlreadyPaid(bytes32 orderId);
    error TransferFailed();

    /// @param treasury_ 离线主收款钱包地址
    /// @param tokens_   本链允许收款的稳定币合约地址（部署后不可更改）
    constructor(address treasury_, address[] memory tokens_) {
        if (treasury_ == address(0)) revert ZeroAddress();
        if (tokens_.length == 0) revert NoTokens();
        TREASURY = treasury_;
        for (uint256 i = 0; i < tokens_.length; i++) {
            address t = tokens_[i];
            if (t == address(0)) revert ZeroAddress();
            if (!acceptedToken[t]) {
                acceptedToken[t] = true;
                _tokens.push(t);
            }
        }
    }

    /// @notice 一步付款：代币直接从 msg.sender 转到 TREASURY
    /// @param orderId 订单号（由后台生成的唯一编号）
    /// @param token   支付的稳定币地址（必须在白名单内）
    /// @param amount  支付数量（按代币最小单位）
    function pay(bytes32 orderId, address token, uint256 amount) external {
        if (!acceptedToken[token]) revert TokenNotAccepted(token);
        if (amount == 0) revert ZeroAmount();
        if (orderPaid[orderId]) revert OrderAlreadyPaid(orderId);
        orderPaid[orderId] = true;

        _safeTransferFrom(token, msg.sender, TREASURY, amount);

        emit Paid(orderId, msg.sender, token, amount, block.timestamp);
    }

    /// @notice 部署时写死的可收款代币列表
    function acceptedTokens() external view returns (address[] memory) {
        return _tokens;
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(
            abi.encodeWithSelector(0x23b872dd, from, to, amount) // transferFrom(address,address,uint256)
        );
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
    }
}
