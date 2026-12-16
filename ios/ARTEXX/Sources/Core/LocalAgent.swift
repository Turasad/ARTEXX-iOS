
import Foundation
import SwiftUI

/// 本地 Agent：在手机上执行规划、工具调用、观察和再次规划。
@MainActor
final class LocalAgent: ObservableObject {
    static let shared = LocalAgent()

    @Published private(set) var running = false
    @Published private(set) var steps: [AgentStep] = []
    @Published private(set) var findings: [LocalFinding] = []
    @Published private(set) var assets: [String] = []
    @Published var currentTask: String = ""
    @Published var lastError: String?

    struct AgentStep: Identifiable, Hashable, Codable {
        var id = UUID()
        var index: Int
        var role: String
        var title: String
        var detail: String
        var ts: Date = Date()
    }

    struct LocalFinding: Identifiable, Hashable, Codable {
        var id = UUID()
        var title: String
        var severity: String
        var asset: String
        var detail: String
        var cveId: String?
        var ts: Date = Date()
    }

    private var history: [LLMMessage] = []
    private var stepIndex = 0

    /// 每次更新时通知外部持久化任务数据。
    var onUpdate: (([AgentStep], [LocalFinding], [String]) -> Void)?

    private var systemPrompt: String {
        """
        你是 ARTEXX 的防御性安全审计 Agent，运行在 iPhone 上。
        你通过 iOS 原生网络能力对用户明确授权的目标进行资产发现和安全检查。

        工作流程：
        1. 先进行 DNS 解析。
        2. 对解析结果进行常见端口检查。
        3. 对发现的开放 HTTP 服务进行指纹识别。
        4. 根据识别出的产品和版本检索技能库及 CVE 知识库。
        5. 只有存在明确证据时才记录安全发现。

        可用工具：
        - dns_resolve(host)
        - scan_ports(host, ports?)
        - http_probe(url)
        - subdomain_enum(domain)
        - search_skills(keyword)
        - search_cve(keyword, min_score?)
        - report_finding(title, severity, asset, detail, cve_id?)
        - list_assets()

        规则：
        1. 每次只调用 1~3 个工具。
        2. 观察工具返回结果后再决定下一步。
        3. 发现开放 HTTP 端口后，可以使用 http_probe 识别服务。
        4. 根据实际识别出的产品检索 CVE，不得编造漏洞编号。
        5. 只对用户明确授权的目标进行检查。
        6. 不执行漏洞利用、破坏性操作、密码攻击或数据窃取。
        7. 每条发现必须对应具体资产和可核实证据。
        8. 最终使用中文总结目标、开放端口、技术栈、发现和建议。
        """
    }

    private var toolSchemas: [[String: Any]] {
        func fn(
            _ name: String,
            _ description: String,
            _ properties: [String: Any],
            _ required: [String]
        ) -> [String: Any] {
            [
                "type": "function",
                "function": [
                    "name": name,
                    "description": description,
                    "parameters": [
                        "type": "object",
                        "properties": properties,
                        "required": required
                    ]
                ]
            ]
        }

        let stringSchema: (String) -> [String: Any] = {
            ["type": "string", "description": $0]
        }

        return [
            fn(
                "dns_resolve",
                "解析域名的 A/AAAA 记录",
                ["host": stringSchema("域名或主机名")],
                ["host"]
            ),

            fn(
                "scan_ports",
                "检查授权目标的 TCP 端口",
                [
                    "host": stringSchema("IP 或域名"),
                    "ports": [
                        "type": "array",
                        "items": ["type": "integer"],
                        "description": "可选端口列表"
                    ]
                ],
                ["host"]
            ),

            fn(
                "http_probe",
                "HTTP 服务指纹探测",
                ["url": stringSchema("完整 HTTP 或 HTTPS URL")],
                ["url"]
            ),

            fn(
                "subdomain_enum",
                "查询常见子域名",
                ["domain": stringSchema("主域名")],
                ["domain"]
            ),

            fn(
                "search_skills",
                "检索内置安全技能库",
                ["keyword": stringSchema("检索关键词")],
                ["keyword"]
            ),

            fn(
                "search_cve",
                "检索 CVE 知识库",
                [
                    "keyword": stringSchema("产品名或 CVE 编号"),
                    "min_score": [
                        "type": "number",
                        "description": "CVSS 最低分数，默认 7"
                    ]
                ],
                ["keyword"]
            ),

            fn(
                "report_finding",
                "记录一条安全发现",
                [
                    "title": stringSchema("发现标题"),
                    "severity": stringSchema("critical/high/medium/low"),
                    "asset": stringSchema("相关资产"),
                    "detail": stringSchema("发现依据与证据"),
                    "cve_id": stringSchema("关联 CVE，可选")
                ],
                ["title", "severity", "asset", "detail"]
            ),

            fn(
                "list_assets",
                "列出本次发现的资产",
                [:],
                []
            )
        ]
    }

    // MARK: - Start

    func start(objective: String, maxSteps: Int = 12) {
        guard !running else { return }

        guard LLMClient.shared.config.ready else {
            lastError = "请先到「模型」页配置 API Key"
            return
        }

        let task = objective.trimmingCharacters(
            in: .whitespacesAndNewlines
        )

        guard !task.isEmpty else {
            lastError = "请输入任务目标"
            return
        }

        running = true
        lastError = nil

        steps.removeAll()
        findings.removeAll()
        assets.removeAll()

        stepIndex = 0
        currentTask = task

        history = [
            LLMMessage(
                role: "system",
                content: systemPrompt
            ),
            LLMMessage(
                role: "user",
                content: "任务目标：\(task)\n请开始。"
            )
        ]

        let safeMaxSteps = min(max(maxSteps, 1), 50)

        Task {
            await loop(maxSteps: safeMaxSteps)
        }
    }

    // MARK: - Stop

    func stop() {
        running = false
        onUpdate?(steps, findings, assets)
    }

    // MARK: - Agent Loop

    private func loop(maxSteps: Int) async {
        var step = 0

        while running && step < maxSteps {
            step += 1

            do {
                let reply = try await LLMClient.shared.complete(
                    messages: history,
                    tools: toolSchemas
                )

                guard running else { return }

                if !reply.content.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ).isEmpty {
                    append(
                        role: "plan",
                        title: "思考",
                        detail: reply.content
                    )
                }

                // 没有工具调用，说明模型已经给出最终回答。
                if reply.toolCalls.isEmpty {
                    append(
                        role: "final",
                        title: "结论",
                        detail: reply.content.isEmpty
                            ? "任务结束。"
                            : reply.content
                    )

                    running = false
                    onUpdate?(steps, findings, assets)
                    return
                }

                // 保存完整 assistant 消息，包括全部工具调用及其 ID。
                history.append(
                    LLMMessage(
                        role: "assistant",
                        content: reply.content,
                        toolCalls: reply.toolCalls
                    )
                )

                // 逐个执行工具，并使用对应的调用 ID 返回结果。
                for call in reply.toolCalls {
                    guard running else {
                        onUpdate?(steps, findings, assets)
                        return
                    }

                    append(
                        role: "tool",
                        title: call.name,
                        detail: call.arguments
                    )

                    let result = await execute(call)

                    append(
                        role: "result",
                        title: call.name + " 结果",
                        detail: String(result.prefix(1200))
                    )

                    history.append(
                        LLMMessage(
                            role: "tool",
                            content: result,
                            toolCallId: call.id
                        )
                    )
                }

            } catch {
                lastError = error.localizedDescription

                append(
                    role: "final",
                    title: "中断",
                    detail: error.localizedDescription
                )

                running = false
                onUpdate?(steps, findings, assets)
                return
            }
        }

        if running {
            append(
                role: "final",
                title: "达到步骤上限",
                detail: "已达到最大执行步骤数 \(maxSteps)，任务停止。"
            )
        }

        running = false
        onUpdate?(steps, findings, assets)
    }

    // MARK: - Append Step

    private func append(
        role: String,
        title: String,
        detail: String
    ) {
        stepIndex += 1

        steps.append(
            AgentStep(
                index: stepIndex,
                role: role,
                title: title,
                detail: detail
            )
        )

        onUpdate?(steps, findings, assets)
    }

    // MARK: - Tool Execution

    private func execute(_ call: ToolCall) async -> String {
        guard
            let data = call.arguments.data(using: .utf8),
            let args = try? JSONSerialization.jsonObject(
                with: data
            ) as? [String: Any]
        else {
            return "错误：工具 \(call.name) 的参数不是有效 JSON。"
        }

        switch call.name {

        case "dns_resolve":
            let host = args["host"] as? String ?? ""

            guard !host.isEmpty else {
                return "错误：缺少 host 参数。"
            }

            let result = NativeScanner.resolve(host)

            if result.addresses.isEmpty {
                return "\(host) 无解析结果"
            }

            return "\(host) → " +
                result.addresses.joined(separator: ", ")

        case "scan_ports":
            let host = args["host"] as? String ?? ""

            guard !host.isEmpty else {
                return "错误：缺少 host 参数。"
            }

            var ports = NativeScanner.topPorts

            if let rawPorts = args["ports"] {
                guard let list = rawPorts as? [Int] else {
                    return "错误：ports 必须是整数数组。"
                }

                guard !list.isEmpty else {
                    return "错误：ports 不能为空数组。"
                }

                guard list.count <= 1000 else {
                    return "错误：一次最多允许检查 1000 个端口。"
                }

                guard list.allSatisfy({
                    (1...65535).contains($0)
                }) else {
                    return "错误：端口范围必须是 1 到 65535。"
                }

                ports = Array(
                    Set(list.compactMap { UInt16(exactly: $0) })
                ).sorted()
            }

            let results = NativeScanner.scanPorts(
                host: host,
                ports: ports,
                timeout: 1.5,
                concurrency: 64
            )

            if results.isEmpty {
                return "\(host) 在 \(ports.count) 个端口上未发现开放端口。"
            }

            for result in results {
                let asset = "\(host):\(result.port)"

                if !assets.contains(asset) {
                    assets.append(asset)
                }
            }

            return results.map { result in
                "\(result.port)/tcp open \(result.ms)ms" +
                (result.banner.map {
                    " | " + String($0.prefix(80))
                } ?? "")
            }.joined(separator: "\n")

        case "http_probe":
            let url = args["url"] as? String ?? ""

            guard
                let parsedURL = URL(string: url),
                ["http", "https"].contains(
                    parsedURL.scheme?.lowercased() ?? ""
                ),
                parsedURL.host != nil
            else {
                return "错误：请输入有效的 HTTP 或 HTTPS URL。"
            }

            guard let fingerprint = NativeScanner.fingerprint(url) else {
                return "\(url) 探测失败。"
            }

            if !assets.contains(url) {
                assets.append(url)
            }

            var output = "HTTP \(fingerprint.status)\n"

            if let title = fingerprint.title {
                output += "标题: \(title)\n"
            }

            if let server = fingerprint.server {
                output += "Server: \(server)\n"
            }

            if let poweredBy = fingerprint.poweredBy {
                output += "X-Powered-By: \(poweredBy)\n"
            }

            if !fingerprint.tech.isEmpty {
                output += "技术栈: " +
                    fingerprint.tech.joined(separator: ", ") + "\n"
            }

            return output

        case "subdomain_enum":
            let domain = args["domain"] as? String ?? ""

            guard !domain.isEmpty else {
                return "错误：缺少 domain 参数。"
            }

            let found = NativeScanner.enumerateSubdomains(
                domain: domain
            )

            if found.isEmpty {
                return "\(domain) 未发现子域。"
            }

            for (host, _) in found {
                if !assets.contains(host) {
                    assets.append(host)
                }
            }

            return found.map {
                "\($0.key) → " + $0.value.joined(separator: ",")
            }.joined(separator: "\n")

        case "search_skills":
            let keyword = args["keyword"] as? String ?? ""

            guard !keyword.isEmpty else {
                return "错误：缺少 keyword 参数。"
            }

            let hits = SkillLibrary.shared
                .filtered(category: nil, query: keyword)
                .prefix(6)

            if hits.isEmpty {
                return "无匹配技能。"
            }

            return hits.map { skill in
                "[\(skill.id)] \(skill.n) | \(skill.cat) | \(skill.d)\n" +
                "  命令: " +
                skill.cmds.joined(separator: " ; ")
            }.joined(separator: "\n\n")

        case "search_cve":
            let keyword = args["keyword"] as? String ?? ""

            guard !keyword.isEmpty else {
                return "错误：缺少 keyword 参数。"
            }

            let minScore = args["min_score"] as? Double ?? 7.0

            guard (0...10).contains(minScore) else {
                return "错误：min_score 必须在 0 到 10 之间。"
            }

            let rows = CVEDatabase.shared.search(
                keyword,
                minScore: minScore,
                limit: 8
            )

            if rows.isEmpty {
                return "无匹配 CVE（\(keyword)）"
            }

            var output: [String] = []

            for row in rows {
                var block =
                    "\(row.id) | CVSS " +
                    "\(String(format: "%.1f", row.score)) " +
                    "\(row.severity) | \(row.vendor)\n" +
                    row.title

                if let guidance = CVEDatabase.shared.guidance(row.id) {
                    block += "\n  类型: \(guidance.type)"
                    block += "\n  前提: " +
                        guidance.prereq.prefix(2).joined(separator: " / ")

                    // 不自动执行载荷，只展示知识库中的参考信息。
                    if let firstPayload = guidance.payload.first {
                        block += "\n  参考信息: \(firstPayload)"
                    }
                }

                output.append(block)
            }

            return output.joined(separator: "\n\n---\n\n")

        case "report_finding":
            let title = args["title"] as? String ?? ""
            let severity = args["severity"] as? String ?? "low"
            let asset = args["asset"] as? String ?? ""
            let detail = args["detail"] as? String ?? ""
            let cveId = args["cve_id"] as? String

            guard
                !title.isEmpty,
                !asset.isEmpty,
                !detail.isEmpty
            else {
                return "错误：记录发现时必须提供 title、asset 和 detail。"
            }

            let allowedSeverity = [
                "critical",
                "high",
                "medium",
                "low"
            ]

            guard allowedSeverity.contains(severity.lowercased()) else {
                return "错误：severity 必须是 critical/high/medium/low。"
            }

            let finding = LocalFinding(
                title: title,
                severity: severity.lowercased(),
                asset: asset,
                detail: detail,
                cveId: cveId
            )

            findings.append(finding)
            onUpdate?(steps, findings, assets)

            return "已记录：\(finding.title)（\(finding.severity)）@ \(finding.asset)"

        case "list_assets":
            return assets.isEmpty
                ? "暂无资产"
                : assets.joined(separator: "\n")

        default:
            return "未知工具：\(call.name)"
        }
    }
}
