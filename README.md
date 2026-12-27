# AwakeBot 半开源公开部分（v1.3.171）

AwakeBot 是独立第三方自动化工具，与 Anubis 官方无关。

v1.3.171 同步支持 Android 安卓版、Windows 桌面版与 Web 网页版，并接入 ABVPS 网络通道；多个机器人共用同一套本地授权与链上白名单机制。

## 私钥与授权
- 本地私钥仅用于授权签名。
- APP 不保存、不查看、不上传私钥，授权结束即清除。
- 安全机制沿用 Awake：一键授权、自动运行，授权随时可撤销，掌控权永远在您手中。

## 合约安全
- 智能合约白名单把执行节点锁在既定动作内，禁止节点把资产转给第三方。
- 按笔透明收费，每笔记录链上公开可查。

## 当前委托合约
| 链 | 版本 | 部署地址 | 源码 |
| --- | --- | --- | --- |
| Anubis（6714） | Delegate V4 | `0xee23ed5c0f8bd1344547930c164dfef27c18bae0` | `AwakeBot7702DelegateFeeV4.sol` |
| Polygon（137） | Delegate V2 | `0xbb932746e3a738ac503d505a4f018ca5368c9354` | `AwakeBot7702DelegatePolygonV2.sol` |

## 公开（可查验）
- `auth7702.js`：EIP-7702 授权请求构造。只向钱包请求授权签名，不发送、不广播交易。
- `keyderive.js`：本机校验私钥格式并推导公开地址，不联网、不外传。
- `local_key_security.py`：本地私钥格式校验、公开地址推导、本地签名参考实现。
- `AwakeBot7702DelegateFeeV4.sol`：Anubis 链 EIP-7702 委托合约 V4。白名单执行、按笔结算服务费至部署时写死的地址、免费提取通道，客户可随时撤销授权。
- `AwakeBot7702DelegatePolygonV2.sol`：Polygon 链 EIP-7702 委托合约 V2。白名单执行、按笔结算服务费至部署时写死的地址、免费提取通道，客户可随时撤销授权。
- `AwakeBotReceiver.sol`：轻量结算合约。`immutable FIXED_DEST` 部署时写死；无 owner、不可升级、无提款函数。
- `AwakeBotForwarder.sol`：可选 CREATE2 转发子合约，只能把代币转到写死的固定目标地址。

## 闭源（不公开）
- 多个机器人的执行时机、低延迟并发广播与节点参数。
