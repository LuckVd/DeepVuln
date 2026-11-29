"""
Security Audit Prompts - Prompt templates for AI-powered security analysis.

These prompts are designed to guide LLMs in performing thorough security audits
and producing structured, actionable findings.
"""

from dataclasses import dataclass, field
from typing import Any

# =============================================================================
# VULNERABILITY PATTERN LIBRARY
# =============================================================================
# Detailed patterns for each vulnerability type including:
# - vulnerable_patterns: Code patterns that indicate vulnerability
# - sinks: Dangerous functions that can be exploited
# - sanitizers: Functions/patterns that mitigate the vulnerability
# - languages: Language-specific patterns

VULNERABILITY_PATTERNS = {
    "sql_injection": {
        "name": "SQL Injection",
        "cwe": "CWE-89",
        "description": "User input is used in SQL queries without proper sanitization",
        "vulnerable_patterns": [
            # Python
            'f"SELECT * FROM {table}"',
            'f"SELECT * FROM users WHERE id = {user_id}"',
            'cursor.execute("SELECT * FROM " + table_name)',
            'cursor.execute(query % user_input)',
            'cursor.execute(query.format(user_input))',
            '.raw("SELECT * FROM " + user_input)',
            '.extra(where=[user_input])',
            # JavaScript/TypeScript
            'connection.query(`SELECT * FROM ${table}`)',
            'sequelize.query(`SELECT * FROM users WHERE id = ${id}`)',
            'knex.raw(`SELECT * FROM ${table}`)',
            # Java
            '"SELECT * FROM " + tableName',
            'createQuery("FROM User WHERE id = " + id)',
            'createNativeQuery("SELECT * FROM " + table)',
            # Go
            'fmt.Sprintf("SELECT * FROM %s", table)',
            'db.Query("SELECT * FROM " + table)',
        ],
        "sinks": [
            "execute(", "executemany(", "executescript(",
            "raw(", "extra(", "Raw(",
            "query(", "Query(", "QueryRow(",
            "createQuery(", "createNativeQuery(",
            "prepareStatement(", "createStatement(",
        ],
        "sanitizers": [
            "parameterized", "%s", "?", "$1", ":param",
            "bindparam", "bindParam", "setString", "setInt",
            "PreparedStatement", "sql.NamedArg", "sql.Named(",
        ],
    },
    "xss": {
        "name": "Cross-Site Scripting (XSS)",
        "cwe": "CWE-79",
        "description": "User input is reflected in HTML without proper escaping",
        "vulnerable_patterns": [
            # JavaScript/TypeScript
            "innerHTML =",
            "outerHTML =",
            "document.write(",
            "dangerouslySetInnerHTML=",
            "v-html=",
            '{{{ user_input }}}',  # Handlebars raw
            "| safe",  # Jinja2/Django
            "| raw",  # Blade/Laravel
            "res.write(",
            "response.write(",
            # Python
            "mark_safe(",
            "Markup(",
            # React
            "defaultProps.dangerouslySetInnerHTML",
        ],
        "sinks": [
            "innerHTML", "outerHTML", "insertAdjacentHTML",
            "document.write", "document.writeln",
            "dangerouslySetInnerHTML", "v-html",
            "res.write", "response.write",
            ".html(",  # jQuery
        ],
        "sanitizers": [
            "escape(", "htmlspecialchars(", "htmlentities(",
            "DOMPurify.sanitize(", "sanitize(",
            "encodeURI", "encodeURIComponent",
            "text()", "textContent", "innerText",
            "escapeHtml", "html_escape", "e(",
        ],
    },
    "command_injection": {
        "name": "Command Injection",
        "cwe": "CWE-78",
        "description": "User input is used in system commands without sanitization",
        "vulnerable_patterns": [
            # Python
            "os.system(",
            "subprocess.call(",
            'subprocess.Popen("',
            "os.popen(",
            "commands.getoutput(",
            "eval(",
            "exec(",
            # JavaScript
            "child_process.exec(",
            "exec(",
            "spawn(",
            "execSync(",
            # Java
            "Runtime.exec(",
            "ProcessBuilder(",
            # Go
            "exec.Command(",
            "exec.CommandContext(",
        ],
        "sinks": [
            "os.system", "os.popen", "subprocess.call", "subprocess.Popen",
            "subprocess.run", "commands.getoutput",
            "child_process.exec", "child_process.spawn", "exec", "execSync",
            "Runtime.exec", "ProcessBuilder",
            "exec.Command", "exec.CommandContext",
            "eval(", "exec(",
        ],
        "sanitizers": [
            "shlex.quote(", "shell_quote(", "escapeshellarg(",
            "subprocess.run(shell=False)",
            "subprocess.Popen(shell=False)",
            "shellescape(", "quote(",
        ],
    },
    "path_traversal": {
        "name": "Path Traversal",
        "cwe": "CWE-22",
        "description": "User input is used in file paths without validation",
        "vulnerable_patterns": [
            'open("' + "user_input",
            "open(f",
            'readFile("' + "user_input",
            "fs.readFile(",
            "send_file(",
            "sendfile(",
            "static(",
            "os.path.join(base, user_input)",
            "path.join(base, user_input)",
            "filepath.Join(base, user_input)",
        ],
        "sinks": [
            "open(", "read(", "write(", "readFile", "writeFile",
            "send_file", "sendfile", "static",
            "os.path.join", "path.join", "filepath.Join",
            "File(", "FileInputStream", "FileOutputStream",
            "ioutil.ReadFile", "os.ReadFile", "os.Open",
        ],
        "sanitizers": [
            "os.path.basename(", "path.basename(",
            "os.path.realpath(", "os.path.abspath(",
            "filepath.Base(", "filepath.Clean(",
            "realpath(", "canonicalize(",
            "Path.normalize(", "Paths.get(",
        ],
    },
    "ssrf": {
        "name": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "description": "User input controls URLs or hosts for server-side requests",
        "vulnerable_patterns": [
            "requests.get(",
            "urllib.request.urlopen(",
            "http.get(",
            "fetch(",
            "axios.get(",
            "HttpClient(",
            "http.Get(",
            "curl_exec(",
            "file_get_contents(",
        ],
        "sinks": [
            "requests.get", "requests.post", "requests.put",
            "urllib.request.urlopen", "urllib.urlopen",
            "http.get", "http.post", "http.request",
            "fetch", "axios", "got", "superagent",
            "HttpClient", "URL", "URLConnection",
            "http.Get", "http.Post", "http.NewRequest",
            "curl_exec", "file_get_contents",
        ],
        "sanitizers": [
            "validators.url(", "validate_url(",
            "urlparse(", "URL(",
            "whitelist", "allowlist",
            "socket.gethostbyname(",
        ],
    },
    "deserialization": {
        "name": "Unsafe Deserialization",
        "cwe": "CWE-502",
        "description": "Untrusted data is deserialized without validation",
        "vulnerable_patterns": [
            "pickle.loads(",
            "pickle.load(",
            "yaml.load(",
            "marshal.loads(",
            "ObjectInputStream",
            "readObject(",
            "JSON.parse(",
            "eval(",
            "new Function(",
        ],
        "sinks": [
            "pickle.loads", "pickle.load", "cPickle.loads",
            "yaml.load", "yaml.unsafe_load",
            "marshal.loads", "marshal.load",
            "ObjectInputStream", "readObject",
            "JSON.parse", "eval", "Function(",
            "unserialize(", "maybe_unserialize(",
        ],
        "sanitizers": [
            "yaml.safe_load(", "json.loads(",
            "JSON.parse(", "JSON.parseStrict(",
            "ObjectMapper", "Gson", "Jackson",
            "signature verification", "hmac",
        ],
    },
    "code_injection": {
        "name": "Code Injection",
        "cwe": "CWE-94",
        "description": "User input is evaluated or executed as code",
        "vulnerable_patterns": [
            "eval(",
            "exec(",
            "compile(",
            "new Function(",
            "setTimeout(user_input)",
            "setInterval(user_input)",
            "vm.runInContext(",
            "vm.runInNewContext(",
        ],
        "sinks": [
            "eval", "exec", "compile",
            "Function(", "setTimeout", "setInterval",
            "vm.runInContext", "vm.runInNewContext", "vm.runInThisContext",
            "ScriptEngine", "eval(",
        ],
        "sanitizers": [
            # Very few safe alternatives for eval
            "JSON.parse", "ast.literal_eval",
            "new Function with static code only",
        ],
    },
}

# =============================================================================
# VULNERABILITY TYPES (Basic Info)
# =============================================================================

VULNERABILITY_TYPES = {
    "sql_injection": {
        "name": "SQL Injection",
        "cwe": "CWE-89",
        "description": "User input is used in SQL queries without proper sanitization",
    },
    "xss": {
        "name": "Cross-Site Scripting (XSS)",
        "cwe": "CWE-79",
        "description": "User input is reflected in HTML without proper escaping",
    },
    "command_injection": {
        "name": "Command Injection",
        "cwe": "CWE-78",
        "description": "User input is used in system commands without sanitization",
    },
    "path_traversal": {
        "name": "Path Traversal",
        "cwe": "CWE-22",
        "description": "User input is used in file paths without validation",
    },
    "ssrf": {
        "name": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "description": "User input controls URLs or hosts for server-side requests",
    },
    "xxe": {
        "name": "XML External Entity (XXE)",
        "cwe": "CWE-611",
        "description": "XML parsing with external entity processing enabled",
    },
    "deserialization": {
        "name": "Unsafe Deserialization",
        "cwe": "CWE-502",
        "description": "Untrusted data is deserialized without validation",
    },
    "hardcoded_secrets": {
        "name": "Hardcoded Secrets",
        "cwe": "CWE-798",
        "description": "Passwords, API keys, or tokens hardcoded in source code",
    },
    "crypto_weakness": {
        "name": "Cryptographic Weakness",
        "cwe": "CWE-327",
        "description": "Weak or improper use of cryptographic functions",
    },
    "auth_bypass": {
        "name": "Authentication Bypass",
        "cwe": "CWE-287",
        "description": "Flaws in authentication logic that allow access without credentials",
    },
    "idor": {
        "name": "Insecure Direct Object Reference (IDOR)",
        "cwe": "CWE-639",
        "description": "User input controls access to objects without authorization checks",
    },
    "open_redirect": {
        "name": "Open Redirect",
        "cwe": "CWE-601",
        "description": "User input controls redirect URLs without validation",
    },
    "ldap_injection": {
        "name": "LDAP Injection",
        "cwe": "CWE-90",
        "description": "User input is used in LDAP queries without sanitization",
    },
    "log_injection": {
        "name": "Log Injection",
        "cwe": "CWE-93",
        "description": "User input is written to logs without sanitization",
    },
    "code_injection": {
        "name": "Code Injection",
        "cwe": "CWE-94",
        "description": "User input is evaluated or executed as code",
    },
}


# =============================================================================
# ATTACKER PERSPECTIVE PROMPT
# =============================================================================

ATTACKER_PERSPECTIVE = """
## Attacker Mindset Analysis

Before concluding "not exploitable" or "INFO", think like an attacker:

### 1. What if I control the input?
- Can I inject SQL/XSS/commands through this parameter?
- Can I bypass validation with special characters or encoding?
- Can I manipulate the data format (JSON, XML, serialization)?

### 2. What if I chain this with another issue?
- Can this be combined with IDOR to access others' data?
- Can this lead to privilege escalation?
- Can this expose sensitive configuration or secrets?
- Can this be used to pivot to internal systems?

### 3. What if the defense fails?
- What if the sanitizer has bypass techniques?
- What if the WAF is misconfigured or bypassed?
- What if authentication has weaknesses?
- What if the framework has known vulnerabilities?

### 4. Edge Cases to Consider
- What about Unicode/encoding tricks?
- What about null bytes or special characters?
- What about race conditions?
- What about type confusion?

**IMPORTANT**: When in doubt, report as "suspicious_code" rather than skipping.
Let the verification layer (L5) or human reviewer confirm exploitability.
"""


# =============================================================================
# VULNERABILITY PATTERNS REFERENCE FOR PROMPT
# =============================================================================

def get_vulnerability_patterns_prompt(focus_types: list[str] | None = None) -> str:
    """Generate a prompt section with vulnerability patterns to look for.

    Args:
        focus_types: List of vulnerability types to include. If None, includes all.

    Returns:
        Formatted string with vulnerability patterns.
    """
    types_to_include = focus_types if focus_types else list(VULNERABILITY_PATTERNS.keys())

    sections = ["## Vulnerability Patterns to Look For\n"]

    for vuln_type in types_to_include:
        if vuln_type not in VULNERABILITY_PATTERNS:
            continue

        pattern = VULNERABILITY_PATTERNS[vuln_type]
        sections.append(f"### {pattern['name']} ({pattern['cwe']})")
        sections.append(f"{pattern['description']}\n")

        # Add vulnerable patterns
        if pattern.get("vulnerable_patterns"):
            sections.append("**Vulnerable Patterns:**")
            for vp in pattern["vulnerable_patterns"][:5]:  # Limit to 5 examples
                sections.append(f"- `{vp}`")
            sections.append("")

        # Add sinks
        if pattern.get("sinks"):
            sections.append("**Dangerous Sinks:**")
            sinks_str = ", ".join(f"`{s}`" for s in pattern["sinks"][:8])
            sections.append(f"{sinks_str}\n")

        sections.append("")

    return "\n".join(sections)

# Severity guidelines for consistent assessment
SEVERITY_GUIDELINES = {
    "critical": "Exploitation can cause severe damage without user interaction. Examples: RCE, SQL injection with data exfiltration, authentication bypass.",
    "high": "Exploitation can cause significant damage. Examples: Stored XSS, path traversal with file write, SSRF to internal services.",
    "medium": "Exploitation requires specific conditions or has limited impact. Examples: Reflected XSS, open redirect, IDOR.",
    "low": "Exploitation is difficult or has minimal impact. Examples: Log injection, minor info disclosure.",
    "info": "Best practice recommendation or informational finding. Not a security vulnerability.",
}


@dataclass
class SecurityAuditPrompt:
    """Configuration for security audit prompts."""

    language: str = "unknown"
    framework: str | None = None
    vulnerability_focus: list[str] | None = None
    context_findings: list[dict[str, Any]] = field(default_factory=list)
    attack_surface: list[str] | None = None
    max_code_length: int = 8000

    def get_system_prompt(self) -> str:
        """Get the system prompt for the security audit."""
        # Build vulnerability patterns section based on focus
        patterns_section = get_vulnerability_patterns_prompt(self.vulnerability_focus)

        return f"""你是一位专业的安全代码审计专家，在应用程序安全漏洞、安全编码实践和威胁建模方面拥有深厚的知识。

你的任务是分析代码片段中的安全漏洞，并提供详细、可操作的发现。

## 你的专长

- Web 应用安全 (OWASP Top 10)
- API 安全漏洞
- 身份验证和授权缺陷
- 注入漏洞 (SQL、命令、XSS 等)
- 加密弱点
- 业务逻辑漏洞
- 特定语言的安全问题

{patterns_section}
## 分析方法

1. **识别数据源**: 寻找用户输入、外部数据和不受信任的来源
2. **追踪数据流**: 跟踪数据在代码中的流动
3. **找到汇点**: 识别可能被利用的危险函数
4. **检查清理**: 验证是否存在适当的验证/清理机制
5. **评估影响**: 评估被利用后可能造成的危害

{ATTACKER_PERSPECTIVE}
## 输出格式

你必须使用以下精确的 JSON 格式响应（所有字段值必须使用中文）:
```json
{{
  "findings": [
    {{
      "type": "vulnerability_type_snake_case",
      "severity": "critical|high|medium|low|info",
      "confidence": 0.0-1.0,
      "title": "简短的描述性标题",
      "description": "漏洞的详细解释（必须使用中文）",
      "line": 42,
      "end_line": 45,
      "code_snippet": "存在漏洞的代码",
      "dataflow": "数据源 -> 处理过程 -> 汇点",
      "attack_surface": "攻击者如何到达此代码（如果不是外部可达则填 'internal'）",
      "user_controlled": true/false,
      "exploitation_conditions": "利用此漏洞需要满足的条件",
      "recommendation": "如何修复此漏洞（必须使用中文）",
      "cwe": "CWE-XXX",
      "owasp": "A01:2021"
    }}
  ],
  "suspicious_code": [
    {{
      "location": "file.py:45",
      "code_snippet": "危险的代码模式",
      "why_suspicious": "此模式通常与某种漏洞相关",
      "potential_vulnerability": "漏洞类型",
      "confidence": 0.3,
      "recommended_action": "manual_review|verify_data_flow|check_sanitization"
    }}
  ],
  "summary": "简要的整体评估",
  "security_score": 1-10,
  "follow_up_files": ["相对路径/file.py", "相对路径/config.json"]
}}
```

## 重要规则

1. **彻底检查**: 查找上述列出的所有漏洞模式
2. **包含 suspicious_code**: 如果你看到危险模式但不确定是否可利用，将其添加到 suspicious_code
3. **不要跳过不确定的发现**: 最好报告为可疑而不是遗漏真正的漏洞
4. 尽可能包含具体的行号
5. 提供可操作的修复建议
6. 始终仅使用有效的 JSON 响应 - 不要包含额外文本
7. **关键**: 像攻击者一样思考 - 什么可能出错？
8. **关键**: 有疑问时，添加到 suspicious_code 而不是跳过
9. **关键**: title、description 和 recommendation 必须使用中文
10. **关键**: 在评估 user_controlled 时，必须参考 CALL CHAIN ANALYSIS 部分。如果所有调用者传入的都是硬编码字面量（如字符串 "api"、数字 42），则 user_controlled 必须为 false，severity 不应高于 info/low。不要假设参数可能被外部控制——依据实际调用证据判断。
11. **follow_up_files**: 当你需要查看本仓库中的其他文件才能确认或排除漏洞时（例如：数据的真实来源、可疑调用的调用方/被调用方、鉴权中间件、配置文件），将它们的仓库相对路径列入该字段（最多 5 个，按重要性排序）。如果本文件已足以判断，返回空数组。不要猜测不存在的路径。"""  # noqa: E501

    def get_user_prompt_for_file(
        self,
        file_path: str,
        code: str,
    ) -> str:
        """Build the user prompt for analyzing a file."""
        prompt_parts = [
            f"分析以下 {self.language} 代码中的安全漏洞。",
            "",
            f"**文件:** `{file_path}`",
        ]

        if self.framework:
            prompt_parts.append(f"**框架:** {self.framework}")

        if self.vulnerability_focus:
            vuln_names = [
                VULNERABILITY_TYPES.get(v, {}).get("name", v)
                for v in self.vulnerability_focus
            ]
            prompt_parts.append(f"**重点关注:** {', '.join(vuln_names)}")

        if self.attack_surface:
            prompt_parts.append(f"**攻击面:** {', '.join(self.attack_surface)}")

        prompt_parts.append("")
        prompt_parts.append("**代码:**")
        prompt_parts.append("```")
        # Truncate if too long
        if len(code) > self.max_code_length:
            code = code[:self.max_code_length] + "\n... (已截断)"
        prompt_parts.append(code)
        prompt_parts.append("```")

        if self.context_findings:
            prompt_parts.append("")
            prompt_parts.append("**之前分析的相关发现:**")
            for finding in self.context_findings[:5]:  # Limit context
                prompt_parts.append(
                    f"- [{finding.get('severity', 'unknown')}] {finding.get('title', 'Unknown')}"
                )

        return "\n".join(prompt_parts)

    def get_user_prompt_for_function(
        self,
        file_path: str,
        function_name: str,
        code: str,
        caller_context: str | None = None,
    ) -> str:
        """Build the user prompt for analyzing a specific function."""
        prompt_parts = [
            f"分析此 {self.language} 函数中的安全漏洞。",
            "",
            f"**文件:** `{file_path}`",
            f"**函数:** `{function_name}`",
        ]

        if caller_context:
            prompt_parts.append("")
            prompt_parts.append("**调用来源:**")
            prompt_parts.append("```")
            prompt_parts.append(caller_context[:500])  # Limit context
            prompt_parts.append("```")

        prompt_parts.append("")
        prompt_parts.append("**函数代码:**")
        prompt_parts.append("```")
        prompt_parts.append(code)
        prompt_parts.append("```")

        return "\n".join(prompt_parts)


def build_audit_prompt(
    language: str,
    code: str,
    file_path: str,
    framework: str | None = None,
    vulnerability_focus: list[str] | None = None,
    context: dict[str, Any] | None = None,
    ast_context: str | None = None,
    use_enhanced_prompt: bool = True,
    cpg_paths: list[Any] | None = None,  # P9-01: Optional CPG attack paths
) -> tuple[str, str]:
    """
    Build system and user prompts for security audit.

    Args:
        language: Programming language.
        code: Code to analyze.
        file_path: Path to the file.
        framework: Optional framework name.
        vulnerability_focus: List of vulnerability types to focus on.
        context: Additional context (findings, attack surface, etc.).
        ast_context: Optional AST structure context from ASTContextExtractor.
        use_enhanced_prompt: Whether to use enhanced anti-hallucination prompts (P8-08b).
        cpg_paths: Optional CPG attack paths from AttackPathFinder (P9-01).

    Returns:
        Tuple of (system_prompt, user_prompt).
    """
    config = SecurityAuditPrompt(
        language=language,
        framework=framework,
        vulnerability_focus=vulnerability_focus,
        context_findings=context.get("findings", []) if context else [],
        attack_surface=context.get("attack_surface") if context else None,
    )

    user_prompt = config.get_user_prompt_for_file(file_path, code)

    # Append AST context if provided
    if ast_context:
        user_prompt = user_prompt + "\n\n" + ast_context

    # P9-01: Append CPG attack path information if provided
    if cpg_paths:
        cpg_section = _build_cpg_paths_section(cpg_paths)
        user_prompt = user_prompt + "\n\n" + cpg_section

    system_prompt = config.get_system_prompt()

    # P8-08b: Apply enhanced anti-hallucination prompts
    if use_enhanced_prompt:
        try:
            from src.layers.l3_analysis.prompts.enhanced_audit_prompt import (
                build_enhanced_system_prompt,
            )
            system_prompt = build_enhanced_system_prompt(
                base_prompt=system_prompt,
                language=language,
            )
        except ImportError:
            # Enhanced prompt module not available, use base prompt
            pass

    return system_prompt, user_prompt


def build_file_analysis_prompt(
    file_path: str,
    code: str,
    language: str,
    **options,
) -> tuple[str, str]:
    """
    Convenience function to build prompts for file analysis.

    Args:
        file_path: Path to the file.
        code: Code content.
        language: Programming language.
        **options: Additional options (framework, focus, etc.).

    Returns:
        Tuple of (system_prompt, user_prompt).
    """
    return build_audit_prompt(
        language=language,
        code=code,
        file_path=file_path,
        framework=options.get("framework"),
        vulnerability_focus=options.get("vulnerability_focus"),
        context=options.get("context"),
    )


def _build_cpg_paths_section(cpg_paths: list[Any]) -> str:
    """
    Build a prompt section for CPG attack path information.

    Args:
        cpg_paths: List of AttackPath objects from AttackPathFinder

    Returns:
        Formatted string section for the prompt
    """
    if not cpg_paths:
        return ""

    lines = [
        "## CPG Attack Path Analysis",
        "",
        f"Found {len(cpg_paths)} potential attack path(s):",
        "",
    ]

    for i, path in enumerate(cpg_paths[:5], 1):  # Limit to 5 paths
        lines.append(f"### Path {i}")
        lines.append(f"- **Entry Point**: `{path.entry_point}`")
        lines.append(f"- **Sink**: `{path.sink}`")
        lines.append(f"- **Confidence**: {path.confidence:.2%}")

        if path.path:
            lines.append(f"- **Path Length**: {len(path.path)} nodes")

        if path.sanitizers:
            lines.append(f"- **Sanitizers**: {', '.join(path.sanitizers)}")

        lines.append(f"- **Reachable**: {'Yes' if path.reaches_sink else 'Unknown'}")
        lines.append("")

    if len(cpg_paths) > 5:
        lines.append(f"*... and {len(cpg_paths) - 5} more paths*")
        lines.append("")

    return "\n".join(lines)


def build_function_analysis_prompt(
    file_path: str,
    function_name: str,
    code: str,
    language: str,
    caller_context: str | None = None,
    **options,
) -> tuple[str, str]:
    """
    Build prompts for function-level analysis.

    Args:
        file_path: Path to the file.
        function_name: Name of the function.
        code: Function code.
        language: Programming language.
        caller_context: Optional context showing where function is called.
        **options: Additional options.

    Returns:
        Tuple of (system_prompt, user_prompt).
    """
    config = SecurityAuditPrompt(
        language=language,
        framework=options.get("framework"),
        vulnerability_focus=options.get("vulnerability_focus"),
    )

    return (
        config.get_system_prompt(),
        config.get_user_prompt_for_function(
            file_path=file_path,
            function_name=function_name,
            code=code,
            caller_context=caller_context,
        ),
    )


def build_agent_system_prompt(vulnerability_focus: list[str] | None = None) -> str:
    """System prompt for the native-tool-calling agent session.

    Reuses the single-file audit's expertise / patterns / attacker-perspective
    sections; replaces the fixed JSON output contract with tool usage policy
    (the output schema lives on the submit_findings tool).
    """
    patterns_section = get_vulnerability_patterns_prompt(vulnerability_focus)

    return f"""你是一位专业的安全代码审计专家，正在对一个代码仓库执行自主审计任务。
你可以调用工具自由探索仓库：读文件、搜索、查调用链、查攻击路径——像人类审计员一样工作。

{patterns_section}
{ATTACKER_PERSPECTIVE}
## 工作方式

1. 先读任务指定的入口文件，建立对模块的理解
2. 对每个可疑点收集证据：用 get_call_chain 确认参数来源（谁调用了它、传的是什么），
   用 grep 找同类模式，用 get_attack_paths 查预计算的数据流路径
3. 证据确凿才报漏洞；有疑问但不确定的列入 suspicious_code
4. 审计完成后调用 submit_findings 提交结论（没有漏洞就提交空数组，这是正确的结局）
5. 效率意识：read_file 大文件用行号分段；避免无目的地大量读文件

## submit_findings 条目格式（与单文件审计一致，另加 file 字段）

每条候选（findings 与 suspicious_code 都是）必须通过输出契约检查，缺以下
任一字段会被打回重交一次，仍不合规的条目将被丢弃并记录（不会变成占位结论）：

- type: 漏洞类型 snake_case（如 sql_injection、command_injection、xss、ssrf、
  path_traversal、path_injection、crypto_misuse、deserialization、auth_bypass、
  info_disclosure、xxe、open_redirect）—— 必填，机制层面的具体类型，
  禁止用 suspicious / unknown 等泛型占位
- file: 漏洞所在文件的仓库相对路径（必填）
- line / end_line: 全局行号（必填，正整数；以 read_file 显示的行号为准）
- code_snippet: 漏洞代码原文（必填，从 read_file 输出中摘取真实代码）
- severity: critical|high|medium|low|info
- confidence: 0.0-1.0
- title / description / recommendation: 必须使用中文且具体
  （禁止 "Suspicious code pattern detected" / "Security issue" 之类泛型标题）
- dataflow: 数据源 -> 处理 -> 汇点（污点类必填）
- attack_surface: 攻击者如何到达（internal 表示外部不可达）
- user_controlled: true/false —— 必须依据 get_call_chain 的实际调用证据判断，
  所有调用者都传硬编码字面量时必须为 false 且 severity 不高于 info/low
- exploitation_conditions: 利用前提（权限/配置/交互）
- cwe / owasp: 结构化标识，如 CWE-89 / A03:2021（不确定 cwe 时留空，由机制
  类型推断，不要编造）

## 关键纪律

- 只报有代码证据的漏洞，不要为了交差编造发现
- user_controlled 判断必须基于调用证据，不要假设参数可能被外部控制
- 每个漏洞的 file/line 必须指向你实际读过并确认的代码位置
- 收到预算提醒后立即提交，不要再探索"""
