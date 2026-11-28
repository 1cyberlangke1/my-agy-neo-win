# Windows：系统提示词模板覆盖

上游 `references/system-prompt.md` 与 `prompt_templates.py` 的 Windows 对应篇：
`win/prompt_templates_win.py`。embed.FS 模板内容**跨平台完全一致**（5 个被改模板的
`stock_sha256` 已逐一验证与 macOS 版相同），所以覆盖文本直接复用仓库根
`templates/v<ver>/system_prompts/` 与 `prompt_overrides.json`，唯一的平台差异是地址换算。

## 1. 平台差异

| 项 | macOS（Mach-O） | Windows（PE） |
| :--- | :--- | :--- |
| 基址 | `VM_BASE = 0x100000000` | `IMAGE_BASE = 0x140000000`（PE 头可选，`ASLR` 运行时重定位，但文件内偏移只跟首选基址走） |
| VA → 文件偏移 | `__TEXT` 段线性换算 | `pe_backend.rva_to_file_off(sections, va - IMAGE_BASE)`（按段表逐段换算） |
| 模板定位 | `slots_from_macho` | `slots_from_pe`：遍历 embed.FS 模板表，键 = `google3/third_party/jetski/prompt/template_provider/templates/` 下的相对名 |

`templates/` 在仓库根，两平台共用同一份 `vX.Y.Z` 目录（上游升级时只新增目录，Windows
零额外工作）；`prompt_templates_win.py` 用 `_HERE.parent / "templates"` 回指。

## 2. 覆盖语义（与上游逐字节一致）

只改 5 个模板槽：等长的 Go 注释填充（内容见 `templates/v<ver>/` 与上游
`references/system-prompt.md` 的逐模板说明），渲染后 stock prompt `18,125 → 9,597`
字符，`tools.json` 与 v1.5.17 逐字节一致——这些结论两边平台共用。

## 3. 命令与验证

```powershell
python -u -X utf8 win\prompt_templates_win.py --probe   # 定位 5 个槽 + stock sha 校验
python -u -X utf8 win\prompt_templates_win.py --apply C:\path\agy.exe
python -u -X utf8 win\prompt_templates_win.py --revert C:\path\agy.exe
```

- `--apply` 就地覆盖 5 个模板槽字节（等长填充，不动其他数据）；幂等（再 apply 值相同）。
- `--revert` 从 apply 时整文件备份 `.tplbak` 恢复。
- 验证闭环：probe → apply → 补丁后 `agy.exe --version` exit 0 → revert 后 SHA-256
  与 stock 一致。

## 4. 版本历史

- v1.5.18：5 模板 stock sha 与 macOS 版逐一致；probe/apply/revert 闭环全绿。
