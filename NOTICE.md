# 来源与许可

桥接项目衍生自 [Fanch-hui/dot-wechat-bridge](https://github.com/Fanch-hui/dot-wechat-bridge)。本地可核对的公开上游基线为 `a84602bd531bc211d1770d3dfbd950ea50c85597`。根目录 LICENSE 保留上游完整 MIT 文本与署名：Copyright (c) 2026 Dot WeChat Bridge contributors。基线的微信网关、队列、租约、媒体与 MCP 服务并非本仓库原创；后续邮件证明、通知器和说明按 MIT 一并提供。运行时依赖适用各自许可证，锁文件不代替依赖许可。

本包从未绑定实例的开发源树整理了 Sites 网桥（含迁移）、两阶段邮件唤醒和通知器入口的依赖模块，不是从生产账号导出。旧 Worker 中的固定收件人、管理员邮箱、域名、实例编号移至部署者自己的配置；未启用网关时不提供站点公钥。Windows 启动脚本是新写的通用入口，未捆绑旧专用 EXE、自动升级程序、签名图标、代理可执行文件或第三方账号。未包含在线历史、生产导出、个人凭据或任何可直接冒用作者服务的配置。
