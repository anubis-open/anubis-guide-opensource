// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title  AwakeBot7702DelegateFee（按笔收费 + 主账户收款升级版，2026-12-25）
 * @notice 基于 EIP-7702「老地址直接授权」，在严格封锁任意第三方转币的前提下，
 *         新增部署时写死的平台主账户收款地址（immutable FEE_RECEIVER）与原子带扣费执行入口。
 *
 * 核心安全边界：
 *  1. 严禁节点直接调用任意 transfer(0xa9059cbb) / transferFrom(0x23b872dd)；
 *  2. FEE_RECEIVER 为 immutable，部署时写死为平台主账户，任何人都无法修改；
 *  3. 仅允许在 executeBatchWithFee 同一笔原子交易内、伴随至少一笔真实白名单业务调用
 *     （非纯 approve）向 FEE_RECEIVER 转出白名单计费代币；
 *  4. 2026-12-25 撤掉链上比例硬顶。仍保留：计费代币必须实际发生业务消耗或增量，
 *     且批内至少有一笔非 approve 的真实业务调用，防止空转抽费。
 *  5. 完整保留客户本人控制权：grantSession / revokeSession / setPaused /
 *     ownerWithdrawToken / ownerWithdrawNative。
 */

interface IERC20Like {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AwakeBot7702DelegateFee {
    // ---------------------------------------------------------------- 不可变配置（部署时写死）
    /// @notice 平台主账户收款地址（部署时写死，不可更改）
    address public immutable FEE_RECEIVER;

    // ---------------------------------------------------------------- 客户地址自己的存储
    address public sessionKey;
    bool public revoked;
    bool public paused;
    bool private _inExec;

    enum FeeMode {
        PreSpend, // 规则 1（Polygon 销毁）/ 规则 4（左螺旋复投）/ 规则 5（加底池）：同步先抽后执行，按业务实际消耗校验上限
        PostGain  // 规则 2A（gLGNS 纯归集）/ 规则 2B（gLGNS 换 DAI 再抢算力）/ 规则 3（A 链 LGNS 领取）：按实际增量校验上限后扣费
    }

    event SessionGranted(address indexed sessionKey);
    event SessionRevoked(address indexed previousSessionKey);
    event PausedSet(bool paused);
    event SessionExecuted(address indexed target, bytes4 indexed selector);
    event FeeCollected(
        address indexed token,
        address indexed receiver,
        uint256 feeAmount,
        uint256 basisAmount,
        uint8 feeMode
    );
    event OwnerTokenWithdrawn(address indexed token, address indexed to, uint256 amount);
    event OwnerNativeWithdrawn(address indexed to, uint256 amount);

    error ZeroFeeReceiver();
    error NotOwner();
    error NotActiveSession();
    error Revoked();
    error Paused();
    error Reentrant();
    error EmptyBatch();
    error LengthMismatch();
    error CalldataTooShort();
    error TargetIsSelf();
    error NotWhitelisted(address target, bytes4 selector);
    error SpenderNotAllowed(address spender);
    error RecipientNotOwner(address recipient);
    error BadCalldata();
    error TokenTransferNotAllowed();
    error FeeTokenNotAllowed(address token);
    error ZeroFeeAmount();
    error BadFeeIndex();
    error NoBusinessCallInBatch();
    error InvalidFeeBasis();
    error ExecutionFailed(bytes returndata);

    constructor(address feeReceiver_) {
        if (feeReceiver_ == address(0)) revert ZeroFeeReceiver();
        FEE_RECEIVER = feeReceiver_;
    }

    // ---------------------------------------------------------------- 权限与防重入
    modifier onlyOwner() {
        if (msg.sender != address(this)) revert NotOwner();
        _;
    }

    modifier nonReentrant() {
        if (_inExec) revert Reentrant();
        _inExec = true;
        _;
        _inExec = false;
    }

    function isOwnerCall() external view returns (bool) {
        return msg.sender == address(this);
    }

    // ---------------------------------------------------------------- 客户本人操作
    function grantSession(address sessionKey_) external onlyOwner {
        require(sessionKey_ != address(0) && sessionKey_ != address(this), "bad session");
        sessionKey = sessionKey_;
        revoked = false;
        emit SessionGranted(sessionKey_);
    }

    function revokeSession() external onlyOwner {
        address prev = sessionKey;
        sessionKey = address(0);
        revoked = true;
        emit SessionRevoked(prev);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit PausedSet(paused_);
    }

    function ownerWithdrawToken(address token, address to, uint256 amount) external onlyOwner {
        _safeTransfer(token, to, amount);
        emit OwnerTokenWithdrawn(token, to, amount);
    }

    function ownerWithdrawNative(address payable to, uint256 amount) external onlyOwner {
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert ExecutionFailed("");
        emit OwnerNativeWithdrawn(to, amount);
    }

    // ---------------------------------------------------------------- 节点执行（无扣费动作，如涡轮激活/领取）
    function executeBySession(address target, bytes calldata data)
        external
        nonReentrant
        returns (bytes memory)
    {
        _checkSession();
        return _execWhitelisted(target, data);
    }

    function executeBatchBySession(address[] calldata targets, bytes[] calldata datas)
        external
        nonReentrant
        returns (bytes[] memory results)
    {
        _checkSession();
        uint256 len = targets.length;
        if (len == 0) revert EmptyBatch();
        if (len != datas.length) revert LengthMismatch();
        results = new bytes[](len);
        for (uint256 i = 0; i < len; i++) {
            results[i] = _execWhitelisted(targets[i], datas[i]);
        }
    }

    // ---------------------------------------------------------------- 节点原子执行 + 按笔收费直打主账户
    /**
     * @notice 在同一笔原子交易内执行白名单业务调用并向 immutable FEE_RECEIVER 划转手续费。
     * @param targets       白名单目标合约列表
     * @param datas         白名单调用数据列表（至少包含一笔非 approve 的真实业务调用）
     * @param feeToken      计费代币地址（必须在当链白名单计费代币中）
     * @param feeAmount     本次应扣手续费数量
     * @param feeAfterCalls PostGain 模式下：在第几笔调用后结算增量并扣费（1..targets.length）；
     *                      PreSpend 模式下必须为 0。
     * @param feeMode       PreSpend（先抽后用）或 PostGain（先得后抽）
     */
    function executeBatchWithFee(
        address[] calldata targets,
        bytes[] calldata datas,
        address feeToken,
        uint256 feeAmount,
        uint256 feeAfterCalls,
        FeeMode feeMode
    ) external nonReentrant returns (bytes[] memory results) {
        _checkSession();
        uint256 len = targets.length;
        if (len == 0) revert EmptyBatch();
        if (len != datas.length) revert LengthMismatch();
        if (!_isFeeToken(block.chainid, feeToken)) revert FeeTokenNotAllowed(feeToken);
        if (feeAmount == 0) revert ZeroFeeAmount();

        if (feeMode == FeeMode.PreSpend) {
            if (feeAfterCalls != 0) revert BadFeeIndex();
            return _execPreSpend(targets, datas, feeToken, feeAmount);
        } else {
            if (feeAfterCalls == 0 || feeAfterCalls > len) revert BadFeeIndex();
            return _execPostGain(targets, datas, feeToken, feeAmount, feeAfterCalls);
        }
    }

    function _execPreSpend(
        address[] calldata targets,
        bytes[] calldata datas,
        address feeToken,
        uint256 feeAmount
    ) internal returns (bytes[] memory results) {
        uint256 len = targets.length;
        results = new bytes[](len);
        uint256 balBefore = _balanceOf(feeToken, address(this));

        // 同步扣费直达主账户（若后续余额不足以完成业务，整笔交易原子回滚）
        _safeTransfer(feeToken, FEE_RECEIVER, feeAmount);

        bool hasBusinessCall = false;
        for (uint256 i = 0; i < len; i++) {
            results[i] = _execWhitelisted(targets[i], datas[i]);
            if (bytes4(datas[i][:4]) != 0x095ea7b3) {
                hasBusinessCall = true;
            }
        }
        if (!hasBusinessCall) revert NoBusinessCallInBatch();

        uint256 balAfter = _balanceOf(feeToken, address(this));
        if (balBefore < balAfter + feeAmount) revert InvalidFeeBasis();
        uint256 spent = balBefore - balAfter - feeAmount;
        if (spent == 0) revert InvalidFeeBasis();

        emit FeeCollected(feeToken, FEE_RECEIVER, feeAmount, spent, uint8(FeeMode.PreSpend));
    }

    function _execPostGain(
        address[] calldata targets,
        bytes[] calldata datas,
        address feeToken,
        uint256 feeAmount,
        uint256 feeAfterCalls
    ) internal returns (bytes[] memory results) {
        uint256 len = targets.length;
        results = new bytes[](len);
        uint256 balBefore = _balanceOf(feeToken, address(this));

        bool hasBusinessCall = false;
        for (uint256 i = 0; i < feeAfterCalls; i++) {
            results[i] = _execWhitelisted(targets[i], datas[i]);
            if (bytes4(datas[i][:4]) != 0x095ea7b3) {
                hasBusinessCall = true;
            }
        }
        if (!hasBusinessCall) revert NoBusinessCallInBatch();

        uint256 balMid = _balanceOf(feeToken, address(this));
        if (balMid <= balBefore) revert InvalidFeeBasis();
        uint256 gained = balMid - balBefore;

        _safeTransfer(feeToken, FEE_RECEIVER, feeAmount);

        // 若同一笔交易内还有后续步骤（例如规则 2B：扣完 2.5% DAI 后剩余 DAI 同步抢算力）
        for (uint256 i = feeAfterCalls; i < len; i++) {
            results[i] = _execWhitelisted(targets[i], datas[i]);
        }

        emit FeeCollected(feeToken, FEE_RECEIVER, feeAmount, gained, uint8(FeeMode.PostGain));
    }

    // ---------------------------------------------------------------- 内部校验与执行
    function _checkSession() internal view {
        if (msg.sender != sessionKey || sessionKey == address(0)) revert NotActiveSession();
        if (revoked) revert Revoked();
        if (paused) revert Paused();
    }

    function _execWhitelisted(address target, bytes calldata data) internal returns (bytes memory) {
        _checkCall(target, data);
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) revert ExecutionFailed(ret);
        emit SessionExecuted(target, bytes4(data[:4]));
        return ret;
    }

    function _checkCall(address target, bytes calldata data) internal view {
        if (target == address(this)) revert TargetIsSelf();
        if (data.length < 4) revert CalldataTooShort();
        bytes4 sel = bytes4(data[:4]);

        // 节点永远不能直接调用任意 transfer / transferFrom
        if (sel == 0xa9059cbb || sel == 0x23b872dd) revert TokenTransferNotAllowed();

        RuleKind kind = _rule(block.chainid, target, sel);
        if (kind == RuleKind.None) revert NotWhitelisted(target, sel);

        if (kind == RuleKind.ApproveSpender) {
            if (data.length != 68) revert BadCalldata();
            address spender = address(uint160(_word(data, 4)));
            if (!_allowedSpender(block.chainid, spender)) revert SpenderNotAllowed(spender);
        } else if (kind == RuleKind.RecipientArg4) {
            if (data.length < 4 + 32 * 6) revert BadCalldata();
            address rcpt = address(uint160(_word(data, 4 + 32 * 4)));
            if (rcpt != address(this)) revert RecipientNotOwner(rcpt);
        } else if (kind == RuleKind.RecipientArg6) {
            if (data.length < 4 + 32 * 8) revert BadCalldata();
            address rcpt = address(uint160(_word(data, 4 + 32 * 6)));
            if (rcpt != address(this)) revert RecipientNotOwner(rcpt);
        } else if (kind == RuleKind.RecipientDynTo) {
            if (data.length < 4 + 32 * 5) revert BadCalldata();
            address rcpt = address(uint160(_word(data, 4 + 32 * 3)));
            if (rcpt != address(this)) revert RecipientNotOwner(rcpt);
        }
    }

    function _word(bytes calldata data, uint256 offset) internal pure returns (uint256 w) {
        assembly {
            w := calldataload(add(data.offset, offset))
        }
    }

    function _balanceOf(address token, address who) internal view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeCall(IERC20Like.balanceOf, (who)));
        if (!ok || ret.length < 32) revert ExecutionFailed(ret);
        return abi.decode(ret, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeCall(IERC20Like.transfer, (to, amount)));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert ExecutionFailed(ret);
    }

    // ---------------------------------------------------------------- 白名单（与原版保持完全一致）
    enum RuleKind {
        None,
        Plain,
        ApproveSpender,
        RecipientArg4,
        RecipientArg6,
        RecipientDynTo
    }

    function _isFeeToken(uint256 chainId, address token) internal pure returns (bool) {
        if (chainId == 137) {
            return token == 0xeB51D9A39AD5EEF215dC0Bf39a8821ff804A0F01; // Polygon LGNS
        }
        if (chainId == 6714) {
            return token == 0x83fd06F0846d9D90B3016bF670Efe2E0B11cDe14 // Anubis DAI
                || token == 0x4D1D808a081FdAc440703b3765FC61f8028C06B8 // Anubis LGNS
                || token == 0x256EdB652db43E721EC6A12B6b51b6967D3bb8cB // Anubis AiLGNS
                || token == 0xf140a92C156e76F5A1d3D6f96284b250330F8F4c; // Anubis gLGNS
        }
        return false;
    }

    function _rule(uint256 chainId, address target, bytes4 sel) internal pure returns (RuleKind) {
        if (chainId == 137) {
            // 规则 1：Polygon 销毁 LGNS 换 gLGNS
            if (target == 0xeB51D9A39AD5EEF215dC0Bf39a8821ff804A0F01 && sel == 0x095ea7b3) return RuleKind.ApproveSpender; // LGNS.approve
            if (target == 0x0e2B1AD54dfd25D9BB09B6244B5975D1098cdF24 && sel == 0x42966c68) return RuleKind.Plain;          // burn(uint256)
            return RuleKind.None;
        }
        if (chainId == 6714) {
            // approve：DAI / LGNS / AiLGNS / gLGNS / AiLGNS-LGNS LP
            if (sel == 0x095ea7b3 && (
                target == 0x83fd06F0846d9D90B3016bF670Efe2E0B11cDe14 ||
                target == 0x4D1D808a081FdAc440703b3765FC61f8028C06B8 ||
                target == 0x256EdB652db43E721EC6A12B6b51b6967D3bb8cB ||
                target == 0xf140a92C156e76F5A1d3D6f96284b250330F8F4c ||
                target == 0xc5029d6e80D2FDCE321B2b51010E9Ce3b1eDf1a2
            )) return RuleKind.ApproveSpender;

            // 规则 4：DAI 抢算力；LGNS 销毁抢算力 burnForPower
            if (target == 0x9E68F61E2615cc1D2C4a2D0026bFc1EBFdf68C1b && (sel == 0x845c9306 || sel == 0xffa6b88a)) return RuleKind.Plain;

            // 规则 3：销毁债券入口 A / B claimAll()
            if ((target == 0x11b10C9827c5B7071E96fcAa143B4e6E86b17c69 || target == 0x3f403751975e1EB06d95901f7FF246513444E71F) && sel == 0xd1058e59) return RuleKind.Plain;

            // 规则 4/5：涡轮、社区金库、Helix 路由、LP 管理
            if (target == 0xE884A336550a4482Ca6A17A3F93aa30Ed4eD9BaD && (sel == 0xadaace55 || sel == 0xd96c5110)) return RuleKind.Plain; // claimUnlocked / activate
            if (target == 0x3DEea5f638cA0dFb03A0873CF4c0b90BA50E1aA2 && sel == 0x064f3406) return RuleKind.Plain;                     // claimStatic
            if (target == 0x0527935979d10685B8571Fa02A8DEDbd6f3024E3 && sel == 0x1a019e37) return RuleKind.RecipientArg4;             // swapExactIn
            if (target == 0x0527935979d10685B8571Fa02A8DEDbd6f3024E3 && sel == 0xe8e33700) return RuleKind.RecipientArg6;             // addLiquidity
            if (target == 0x5DDC8a13eaBda89593BEB885aB8b2afda26a3587 && (sel == 0x47e7ef24 || sel == 0x1e83409a)) return RuleKind.Plain; // gauge deposit / claim

            // 规则 2：600 天释放领取、换 DAI
            if ((target == 0xaC9e27714266766Ab0a6908C6ccD899E7f90108f || target == 0x8c6C69d640A392645EBcD021d3bfD8dD177cCeFB) && sel == 0xd1058e59) return RuleKind.Plain; // claimAll
            if (target == 0x3E412E02B6157fBE80b6C6697f3Ce1142E629019 && sel == 0x5c11d795) return RuleKind.RecipientDynTo;             // swapExactTokensForTokensSupportingFeeOnTransferTokens
            // Bot 9：新生态涡轮 4.0X sell / activate
            if (target == 0x229e0aA54ebcFD887a1c06bc649AD1AFcA87486A && sel == 0xd3c9727c) return RuleKind.Plain; // sell(uint256,uint256,uint256)
            if (target == 0x229e0aA54ebcFD887a1c06bc649AD1AFcA87486A && sel == 0x0be07609) return RuleKind.Plain; // activate(uint256,uint256,uint256,uint256,uint256,uint256)
            return RuleKind.None;
        }
        return RuleKind.None;
    }

    function _allowedSpender(uint256 chainId, address spender) internal pure returns (bool) {
        if (chainId == 137) {
            return spender == 0x0e2B1AD54dfd25D9BB09B6244B5975D1098cdF24;
        }
        if (chainId == 6714) {
            return spender == 0x9E68F61E2615cc1D2C4a2D0026bFc1EBFdf68C1b
                || spender == 0xE884A336550a4482Ca6A17A3F93aa30Ed4eD9BaD
                || spender == 0x0527935979d10685B8571Fa02A8DEDbd6f3024E3
                || spender == 0x5DDC8a13eaBda89593BEB885aB8b2afda26a3587
                || spender == 0x3E412E02B6157fBE80b6C6697f3Ce1142E629019
                || spender == 0x229e0aA54ebcFD887a1c06bc649AD1AFcA87486A;
        }
        return false;
    }

    function isWhitelisted(address target, bytes4 sel) external view returns (bool) {
        return _rule(block.chainid, target, sel) != RuleKind.None && sel != 0xa9059cbb && sel != 0x23b872dd;
    }

    function isFeeToken(address token) external view returns (bool) {
        return _isFeeToken(block.chainid, token);
    }

    receive() external payable {}
}
