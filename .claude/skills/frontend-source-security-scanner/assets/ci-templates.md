# CI 集成模板

## GitHub Actions

```yaml
- name: Frontend Source Security Scan
  run: python -m scanner scan ./dist --sourcemap --report sarif --out docs/cve --fail-on high
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: docs/cve/results.sarif
```

## GitLab CI

```yaml
frontend-scan:
  script: python -m scanner scan ./dist --report sarif --out docs/cve --fail-on high
  artifacts:
    reports:
      sast: docs/cve/results.sarif
```

## pre-commit

```yaml
- repo: local
  hooks:
    - id: fe-scan
      name: frontend source scan
      entry: python -m scanner scan ./src --fail-on critical
      language: system
      pass_filenames: false
```

CI 模板中的 `docs/cve` 相对项目根目录（CI checkout 根目录），输出目录由扫描器自动创建；Skill 根目录执行时对应 `../../../docs/cve`。

CI 应区分退出码 1（真漏洞）与 2/3/4（工具问题），不要把工具故障当作漏洞。

注意：`--fail-on` 只对复核确认可阻断的 finding 生效。默认离线复核下，B 类规则通常为 `suspected`，即使严重度为 high 也会降为 `note` 且不阻断；若 CI 必须阻断这类问题，请接入在线/插件 reviewer 使其达到 `confirmed + confidence>=0.85`，或改用属于 A 类规则的目标。
