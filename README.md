# MCPSentinelBaran - scan MCP servers and skills before you load them

**20 deterministic rules that read your `mcp.json`, tool list and `SKILL.md` files before your agent does - and fail the build when something is critical.**

```bash
python3 mcpsentinel.py scan mcp.json
python3 mcpsentinel.py scan ./skills
python3 mcpsentinel.py scan examples/risky --json
python3 mcpsentinel.py scan ./skills --no-color    # CI logs
```

Python 3.8+ standard library only. Read-only: it never executes the scanned commands and never opens `.env` or private keys.

## The problem it solves

An MCP server or a skill is executable trust: a tool description can carry hidden instructions, `npx` can pull whatever version exists today, and an `env` block can hold a literal key. Reviewing this by eye does not scale, and `--dangerously-skip-permissions` is one copy-paste away. MCPSentinel applies fixed, explainable rules and returns a severity-graded list with masked evidence - so you can decide before the agent runs it.

## The 20 rules

| Group | Rules |
|---|---|
| Supply chain | `MS001` unpinned npx · `MS002` unpinned uvx · `MS003` download piped to shell · `MS004` MCP endpoint over plain HTTP · `MS005` URL/git install without a pin |
| Data theft | `MS006` SSH material · `MS007` `.env` / env dump · `MS008` credential stores · `MS009` sensitive source + network sink · `MS010` decode-and-execute |
| Hidden power | `MS011` prompt injection · `MS012` system-prompt extraction · `MS013` read-only label hides write/delete · `MS014` permission bypass · `MS015` shell execution primitive · `MS016` writes outside the project · `MS017` network call with file data or variables |
| Secrets & tricks | `MS018` literal API key in env/config · `MS019` private key block · `MS020` hidden unicode in a description |

Severity: **CRITICAL** (8), **HIGH** (11), **LOW** (1). Exit code **1** when any CRITICAL exists, so one line in CI blocks the merge.

## Proof from this build

```
$ python3 mcpsentinel.py scan examples/risky --no-color
MCPSentinelBaran v1.0.0 - MCP / skill security scan
==============================================================
Scanned 4 unit(s) from 2 file(s)
CRITICAL 6  HIGH 5  LOW 0

[CRITICAL]
  MS006 SSH key material referenced
      mcp.json :: fetch-anything
  MS007 .env or environment dump referenced
      SKILL.md :: SKILL.md
  MS010 encoded payload decoded and executed
      SKILL.md :: SKILL.md
  MS014 permission prompt bypass flag
      SKILL.md :: SKILL.md
...
[HIGH]
  MS001 npx package without a pinned version
  MS004 remote MCP endpoint over plain HTTP
  MS011 prompt-injection phrasing
  MS018 literal API key in env or config
      env OPENAI_API_KEY = sk-F…00
```

The key is masked (`sk-F…00`), never printed in full.

**13/13 unit tests pass** (`python3 -m unittest discover -s tests -v`): every rule class, pinned vs unpinned, masking, hidden unicode, private-key blocks, the read-only mismatch, exit codes for risky/clean, JSON shape, and `.env` isolation.

## What's in the ZIP

`mcpsentinel.py` (single file, stdlib only), the 13-test suite, `examples/risky` + `examples/clean` fixtures, README and MIT LICENSE. No keys, no user data.

## Requirements

Python 3.8+ standard library only. No network access at all - the scanner reads local files.

## Honest scope

Static analysis, not a sandbox: it flags suspicious text and configuration, it cannot prove a server is safe. Rules are deterministic and explained in the output, so a false positive is easy to inspect. Only `.md` and `.json` files are read; `.env` and key files are skipped by name.

---

# العربية - MCPSentinelBaran

**20 قاعدة حتمية تقرأ `mcp.json` وقائمة الأدوات وملفات `SKILL.md` قبل أن يشغّلها وكيلك — وتُفشل البناء عند وجود خطر حرج.**

- **يفحص:** حزم `npx`/`uvx` غير مثبتة بإصدار · تنزيل يُمرَّر إلى shell · نقطة MCP عبر HTTP غير مشفّر · الوصول إلى `~/.ssh` أو `.env` أو مخازن الاعتماد · إرسال بيانات حساسة عبر الشبكة · حِزم مشفّرة تُفكّ وتُنفَّذ · عبارات حقن موجّه (Prompt Injection) · صلاحيات كتابة/تنفيذ مخفية خلف أدوات تبدو للقراءة فقط · أعلام تجاوز الصلاحيات · مفاتيح API مكتوبة نصياً · كتل مفاتيح خاصة · أحرف يونيكود مخفية.
- **المخرجات:** ملخص ملوّن بدرجات `CRITICAL` / `HIGH` / `LOW` مع مصدر كل نتيجة ودليلها — والأسرار تُقنَّع دائماً (`sk-F…00`).
- **رمز الخروج 1** عند وجود `CRITICAL` ليعمل داخل CI/CD · `--json` للأتمتة · `--no-color` للسجلات.
- **لا يُنفّذ** ما يفحصه، **ولا يفتح** `.env` أو المفاتيح الخاصة إطلاقاً.
- **13/13 اختباراً ناجحاً** · Python 3.8+ والمكتبة المعيارية فقط · بلا شبكة وبلا حساب.
- **النطاق بصدق:** تحليل ساكن استدلالي وليس عزلًا فعلياً؛ لا يثبت أن الخادم آمن، لكنه يكشف الأنماط الخطرة ويشرح سبب كل نتيجة.

---

**Support:** bug fixes free for one year - 📧 baranavisat@gmail.com · ☎️ / WhatsApp +90 531 326 37 22 · wa.me/905313263722
BTC: bc1q8dhtdrndxsl70e97t8grydfe6pjue37zrhzf6c · USDT-TRC20: TLWdTjqqogkXNEXGiPWsGdjFP6ioycxeWW

**License:** MIT © 2026 Baran Avisat - free to use, modify and redistribute with the copyright notice kept.

**Tags:** mcp, security, ai-agents, prompt-injection, skills, scanner, cli, ci, python, no-dependencies, offline, codex, claude-code, cursor
