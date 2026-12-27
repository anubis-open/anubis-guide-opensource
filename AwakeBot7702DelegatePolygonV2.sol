// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title  AwakeBot7702DelegatePolygonV2（Polygon 137，Delegate V2）
 * @notice 基于 EIP-7702「老地址直接授权」，专为 Polygon (137) 打造：
 *  1. 严禁节点直接调用任意 transfer(0xa9059cbb) / transferFrom(0x23b872dd)；
 *  2. FEE_RECEIVER 为 immutable，部署时写死，任何人都无法修改；
 *  3. 两层结算 executeBatchWithTwoLayerFee：
 *     - Layer 1：Polygon 原生 POL 网络费结算至 sessionKey（执行节点）；
 *     - Layer 2：ERC20 服务费（LGNS / DAI）结算至 immutable FEE_RECEIVER；
 *  4. 零费率免费提取通道 executeFreeClaim（以及 feeAmount == 0 的两层调用）：
 *     - 铸造360/600天 turbineExtraInterest(0x3829cab1)；
 *     - 长期流动性债券 claimInterest(0x2eb375ea)；
 *     - Polygon 涡轮 redeemSilence(0x5638f1f3) 到期免费领取；
 *  5. 长期流动性债券 redeem(address,uint256,bool) 0x4458a14c 强制校验 arg0 == address(this) 且 arg2 == false，
 *     链上锁定禁止「領取並質押」。
 *  6. 完整保留客户本人控制权：grantSession / revokeSession / setPaused /
 *     ownerWithdrawToken / ownerWithdrawNative。
 *
 *  部署地址：Polygon 137  0xbb932746e3a738ac503d505a4f018ca5368c9354
 */

interface IERC20Like {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

contract AwakeBot7702DelegatePolygonV2 {
    address public immutable FEE_RECEIVER;

    address public sessionKey;
    bool public revoked;
    bool public paused;
    bool private _inExec;

    enum FeeMode {
        PreSpend,
        PostGain
    }

    event SessionGranted(address indexed sessionKey);
    event SessionRevoked(address indexed previousSessionKey);
    event PausedSet(bool paused);
    event SessionExecuted(address indexed target, bytes4 indexed selector);
    event FreeClaimExecuted(address indexed target, bytes4 indexed selector);
    event GasReimbursed(address indexed sessionKey, uint256 nativeAmount);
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
    error NotFreeClaimWhitelisted(address target, bytes4 selector);
    error SpenderNotAllowed(address spender);
    error RecipientNotOwner(address recipient);
    error RestakeNotAllowed();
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

    // ---------------------------------------------------------------- 节点无扣费执行 / 零费率免费提取通道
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

    function executeFreeClaim(address target, bytes calldata data)
        external
        nonReentrant
        returns (bytes memory ret)
    {
        _checkSession();
        if (data.length < 4) revert CalldataTooShort();
        bytes4 sel = bytes4(data[:4]);
        if (!_isFreeClaim(block.chainid, target, sel)) revert NotFreeClaimWhitelisted(target, sel);
        ret = _execWhitelisted(target, data);
        emit FreeClaimExecuted(target, sel);
    }

    // ---------------------------------------------------------------- V1 兼容：单层 ERC20 服务费（转入部署时写死的 FEE_RECEIVER）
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

    // ---------------------------------------------------------------- V2 两层分账：Layer 1 原生 POL -> sessionKey，Layer 2 ERC20 服务费 -> FEE_RECEIVER
    function executeBatchWithTwoLayerFee(
        address[] calldata targets,
        bytes[] calldata datas,
        uint256 gasReimburseNative,
        address feeToken,
        uint256 feeAmount,
        uint256 feeAfterCalls,
        FeeMode feeMode
    ) external nonReentrant returns (bytes[] memory results) {
        _checkSession();
        uint256 len = targets.length;
        if (len == 0) revert EmptyBatch();
        if (len != datas.length) revert LengthMismatch();

        if (feeAmount == 0) {
            if (feeAfterCalls != 0) revert BadFeeIndex();
            results = new bytes[](len);
            bool hasBusinessCall = false;
            for (uint256 i = 0; i < len; i++) {
                results[i] = _execWhitelisted(targets[i], datas[i]);
                if (bytes4(datas[i][:4]) != 0x095ea7b3) {
                    hasBusinessCall = true;
                }
            }
            if (!hasBusinessCall) revert NoBusinessCallInBatch();
        } else {
            if (!_isFeeToken(block.chainid, feeToken)) revert FeeTokenNotAllowed(feeToken);
            if (feeMode == FeeMode.PreSpend) {
                if (feeAfterCalls != 0) revert BadFeeIndex();
                results = _execPreSpend(targets, datas, feeToken, feeAmount);
            } else {
                if (feeAfterCalls == 0 || feeAfterCalls > len) revert BadFeeIndex();
                results = _execPostGain(targets, datas, feeToken, feeAmount, feeAfterCalls);
            }
        }

        if (gasReimburseNative > 0) {
            (bool ok, ) = payable(sessionKey).call{value: gasReimburseNative}("");
            if (!ok) revert ExecutionFailed("");
            emit GasReimbursed(sessionKey, gasReimburseNative);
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

        if (sel == 0xa9059cbb || sel == 0x23b872dd) revert TokenTransferNotAllowed();

        RuleKind kind = _rule(block.chainid, target, sel);
        if (kind == RuleKind.None) revert NotWhitelisted(target, sel);

        if (kind == RuleKind.ApproveSpender) {
            if (data.length != 68) revert BadCalldata();
            address spender = address(uint160(_word(data, 4)));
            if (!_allowedSpender(block.chainid, spender)) revert SpenderNotAllowed(spender);
        } else if (kind == RuleKind.RecipientArg0) {
            if (data.length < 4 + 32) revert BadCalldata();
            address rcpt = address(uint160(_word(data, 4)));
            if (rcpt != address(this)) revert RecipientNotOwner(rcpt);
        } else if (kind == RuleKind.BondRedeemNoStake) {
            // redeem(address _receiver, uint256 _bondId, bool _stake) -> 强制 _receiver == address(this) 且 _stake == false
            if (data.length != 4 + 32 * 3) revert BadCalldata();
            address rcpt = address(uint160(_word(data, 4)));
            if (rcpt != address(this)) revert RecipientNotOwner(rcpt);
            uint256 stakeFlag = _word(data, 4 + 32 * 2);
            if (stakeFlag != 0) revert RestakeNotAllowed();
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

    // ---------------------------------------------------------------- 白名单（Polygon 137 全量 V2）
    enum RuleKind {
        None,
        Plain,
        ApproveSpender,
        RecipientArg0,
        BondRedeemNoStake,
        RecipientDynTo
    }

    function _isFeeToken(uint256 chainId, address token) internal pure returns (bool) {
        if (chainId == 137) {
            return token == 0xeB51D9A39AD5EEF215dC0Bf39a8821ff804A0F01 // Polygon LGNS
                || token == 0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063; // Polygon DAI
        }
        return false;
    }

    function _isFreeClaim(uint256 chainId, address target, bytes4 sel) internal pure returns (bool) {
        if (chainId == 137) {
            // 铸造 360/600天 额外收益进涡轮（免费）
            if ((target == 0x6652d0f0D7aEc5070804E55b7023d32B9Bbc4190
              || target == 0x8cA97F41d2C81AF050656e8AD0Cf543820a24504
              || target == 0x14fcA7bfa779A4172c9b2DE61fd352C005442520)
                && sel == 0x3829cab1) return true;
            // 长期流动性债券 爆块认领进涡轮（免费）
            if ((target == 0x6c0Ac888b075c6b5141cbC1Da6170B6686aFd07D
              || target == 0x9b081323d11A2A61f43701A4007a4a98357c57A1)
                && sel == 0x2eb375ea) return true;
            // 马蹄链涡轮 到期免费领取
            if (target == 0x07Ff4e06865de4934409Aa6eCea503b08Cc1C78d
                && sel == 0x5638f1f3) return true;
        }
        return false;
    }

    function _rule(uint256 chainId, address target, bytes4 sel) internal pure returns (RuleKind) {
        if (chainId == 137) {
            // approve：Polygon LGNS / DAI
            if (sel == 0x095ea7b3 && (
                target == 0xeB51D9A39AD5EEF215dC0Bf39a8821ff804A0F01 ||
                target == 0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063
            )) return RuleKind.ApproveSpender;

            // Polygon 销毁 LGNS 换 gLGNS
            if (target == 0x0e2B1AD54dfd25D9BB09B6244B5975D1098cdF24 && sel == 0x42966c68) return RuleKind.Plain; // burn(uint256)

            // Polygon 铸造 360天 / 600天 长期质押（三项领取：爆塊獎勵 / 本金 / 額外收益進渦輪）
            if ((target == 0x6652d0f0D7aEc5070804E55b7023d32B9Bbc4190
              || target == 0x8cA97F41d2C81AF050656e8AD0Cf543820a24504
              || target == 0x14fcA7bfa779A4172c9b2DE61fd352C005442520)
                && (sel == 0xd286f3cf || sel == 0xd9f0f7f5 || sel == 0x3829cab1)) return RuleKind.Plain;

            // Polygon 长期流动性债券（Legacy 360 Bond + Alt Bond）
            // 認領爆塊進渦輪（免费）：claimInterest(uint256) 0x2eb375ea
            if ((target == 0x6c0Ac888b075c6b5141cbC1Da6170B6686aFd07D
              || target == 0x9b081323d11A2A61f43701A4007a4a98357c57A1)
                && sel == 0x2eb375ea) return RuleKind.Plain;
            // 領取本金到錢包：redeem(address,uint256,bool) 0x4458a14c，强制 _stake == false（严禁領取並質押）
            if ((target == 0x6c0Ac888b075c6b5141cbC1Da6170B6686aFd07D
              || target == 0x9b081323d11A2A61f43701A4007a4a98357c57A1)
                && sel == 0x4458a14c) return RuleKind.BondRedeemNoStake;

            // Polygon 涡轮（參與交易 silence 0x46a73fb1 / 領取 redeemSilence 0x5638f1f3，强制 _recipient == address(this)）
            if (target == 0x07Ff4e06865de4934409Aa6eCea503b08Cc1C78d
                && (sel == 0x46a73fb1 || sel == 0x5638f1f3)) return RuleKind.RecipientArg0;

            // QuickSwap Router（LGNS -> DAI 兑换，强制 to == address(this)）
            if (target == 0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff
                && (sel == 0x5c11d795 || sel == 0x38ed1739)) return RuleKind.RecipientDynTo;

            return RuleKind.None;
        }
        return RuleKind.None;
    }

    function _allowedSpender(uint256 chainId, address spender) internal pure returns (bool) {
        if (chainId == 137) {
            return spender == 0x0e2B1AD54dfd25D9BB09B6244B5975D1098cdF24
                || spender == 0x07Ff4e06865de4934409Aa6eCea503b08Cc1C78d
                || spender == 0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff;
        }
        return false;
    }

    function isWhitelisted(address target, bytes4 sel) external view returns (bool) {
        return _rule(block.chainid, target, sel) != RuleKind.None && sel != 0xa9059cbb && sel != 0x23b872dd;
    }

    function isFreeClaimWhitelisted(address target, bytes4 sel) external view returns (bool) {
        return _isFreeClaim(block.chainid, target, sel);
    }

    function isFeeToken(address token) external view returns (bool) {
        return _isFeeToken(block.chainid, token);
    }

    receive() external payable {}
}
