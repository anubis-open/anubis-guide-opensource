"""
Anubis Bot 本地安全签名模块（半开源公开部分 · 参考实现）

Anubis Bot is an independent third-party tool, not affiliated with Anubis official.

本模块只负责三件事，任何懂技术的朋友都可以逐行审阅：
1. 校验用户在本机填写的私钥格式；
2. 由私钥推导公开地址（用于界面显示“对应地址”，不显示私钥本身）；
3. 在本机对交易做签名，只输出“已签名交易”，私钥绝不出现在返回值、日志或网络请求中。

安全边界：
- 私钥只在用户自己的设备上处理；安卓正式版加密保存于系统安全保险箱（Android Keystore）。
- 本模块没有任何上传、备份、远程读取私钥的代码；不导入任何网络库。
- 节点只接收并转发“已签名交易”，其中不含私钥。

说明：抢单时机、低延迟广播与节点参数属于闭源部分，不在本模块内。
"""
import re

__all__ = ["is_valid_private_key", "derive_address", "sign_transaction_locally"]

_HEX64 = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")


def _normalize(private_key: str) -> bytes:
    if not isinstance(private_key, str) or not _HEX64.match(private_key.strip()):
        raise ValueError("私钥格式无效（内容不显示）")
    s = private_key.strip()
    if s.lower().startswith("0x"):
        s = s[2:]
    return bytes.fromhex(s)


def is_valid_private_key(private_key: str) -> bool:
    """只检查格式，不输出私钥。"""
    try:
        _normalize(private_key)
        return True
    except ValueError:
        return False


def derive_address(private_key: str) -> str:
    """由私钥推导公开地址；返回值只有公开地址。"""
    from eth_account import Account
    return Account.from_key(_normalize(private_key)).address


def sign_transaction_locally(private_key: str, tx: dict) -> str:
    """在本机签名交易，只返回已签名的原始交易（十六进制），不含私钥。"""
    from eth_account import Account
    signed = Account.sign_transaction(tx, _normalize(private_key))
    raw = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
    return raw.hex() if hasattr(raw, "hex") else str(raw)
