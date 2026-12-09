# Security, Compliance, and Risk Notice (`Dainsleif`)

> **Important License Clarification**: This document is an **informational security, compliance, and risk notice** only. It does **not** modify, narrow, or add any additional restrictions to the [GNU General Public License v3.0 (GPL-3.0)](LICENSE) under GPLv3 Section 7. Your rights to use, study, modify, and redistribute the source code are governed solely by the unmodified text of `LICENSE`.

---

## 1. Intended Purpose & Authorized Testing Only

**Dainsleif** is an independent open-source software project intended exclusively for:

- Network security research and TLS trust-policy verification on **applications and devices that you own**, or
- Controlled testing environments for which you hold **explicit prior authorization** from the rightful owner.

Users are solely responsible for ensuring that their use of Dainsleif complies with all applicable local, national, and international laws, regulations, employment/audit policies, and third-party terms of service. **Do not misuse or abuse this project for unauthorized interception, credential theft, circumventing third-party access controls, or any unlawful activity.**

---

## 2. Experimental Nature, Stability & No Warranty (GPLv3 §§ 15–16)

Low-level Android runtime instrumentation, system certificate mounting, and native/ART hooking are inherently fragile across OS upgrades, OEM builds, ABI changes, and application updates.

- **Not for Production Use**: Dainsleif is **not guaranteed to be stable, complete, or suitable for production environments**. It may cause application crashes, boot/module conflicts, data corruption, or service disruption.
- **Provided "AS IS" — No Warranty**: Consistent with Sections 15 and 16 of the [GNU General Public License v3.0](LICENSE), Dainsleif is distributed in the hope that it will be useful, **WITHOUT ANY WARRANTY**; without even the implied warranty of **MERCHANTABILITY** or **FITNESS FOR A PARTICULAR PURPOSE**.
- **Sole User Responsibility**: To the maximum extent permitted by applicable law, **all risks, production incidents, damages, data loss, third-party service consequences, and legal liabilities arising from deploying, modifying, or using Dainsleif rest solely with the user**. Neither the project contributors nor the **Shirabe Developers** assume any liability or legal responsibility for any use or misuse of this software.

---

## 3. Independence from Commercial Offerings

- Dainsleif is developed and distributed as a **standalone, non-commercial open-source project** completely decoupled from any closed-source or commercial desktop products.
- **No commercial support, paid customization, SLA, or commercial integration services are offered for Dainsleif.**

---

## 4. Contact Channels

- **Security Vulnerability Disclosures**: `security@shirabe.de`
- **Development Issues & Feature Requests**: `developer@shirabe.de`

*(Please do not send commercial inquiries, paid custom-hooking requests, or requests to target specific third-party applications; such requests will not be accepted.)*

---

## 中文简要声明（仅供参考，法律文本以英文及原版 GPLv3 为准）

1. **非附加许可限制**：本文件仅为合规与风险告知声明，**不构成对原版 [GPLv3 许可证](LICENSE) 第 7 条的额外限制**。
2. **仅限自有与授权测试**：`Dainsleif` 仅面向自有应用或已获明确书面授权的受控测试环境，严禁用于任何未经授权的流量窃取、恶意滥用或违反当地法律法规与第三方服务条款的行为。
3. **非生产稳定 & 免责**：底层 Android Hook 与证书测试机制跨系统版本存在固有不稳定性，**不保证适用于生产环境**；依据 GPLv3 第 15–16 条，软件按现状（AS IS）提供、**不提供任何明示或暗示担保**。任何因使用或滥用本软件导致的崩溃、生产事故、数据损失及法律责任均由使用者自行承担，与项目作者及 **Shirabe Developers** 无关。
4. **完全非商业独立**：本项目与任何商业产品及对公商业服务完全切割，不提供商业担保、SLA 或付费定制。
5. **反馈通道**：安全漏洞披露请联系 `security@shirabe.de`；开发问题与功能需求请联系 `developer@shirabe.de`。
