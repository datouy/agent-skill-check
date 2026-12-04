# CI and editor integrations

The CLI exposes text, JSON, SARIF, and JUnit output from one result contract.

## GitHub Actions

The repository includes a composite action:

```yaml
- uses: datouy/agent-skill-check@v0.2.0
  with:
    path: path/to/skill
    mode: verify
    allow-exec: "true"
    baseline: baseline.json
    cache-dir: ${{ runner.temp }}/agent-skill-check-cache
    format: sarif
```

Use a pinned commit SHA for higher assurance. Upload SARIF or JUnit output in a
step guarded by `if: always()` because a failing gate exits non-zero.

## GitLab CI

```yaml
agent-skill-check:
  image: python:3.13
  variables:
    ASC_CACHE: $CI_PROJECT_DIR/.cache/agent-skill-check
  before_script:
    - python -m pip install agent-skill-check
  script:
    - >-
      agent-skill-check scan skills --format junit --cache-dir "$ASC_CACHE"
      > agent-skill-check.xml
  artifacts:
    when: always
    reports:
      junit: agent-skill-check.xml
```

For complete behavior verification, use a runner with Docker and run
`agent-skill-check verify`. Keep the cache outside the scanned Skill directory.

## Azure Pipelines

```yaml
- script: python -m pip install agent-skill-check
  displayName: Install Agent Skill Check
- script: agent-skill-check scan skills --format junit > $(Build.ArtifactStagingDirectory)/agent-skill-check.xml
  displayName: Scan Agent Skills
  continueOnError: true
- task: PublishTestResults@2
  inputs:
    testResultsFormat: JUnit
    testResultsFiles: $(Build.ArtifactStagingDirectory)/agent-skill-check.xml
  condition: always()
```

## VS Code

SARIF can be opened with a SARIF viewer extension. A task can write output to a
workspace-relative file:

```json
{
  "version": "2.0.0",
  "tasks": [{
    "label": "Agent Skill Check",
    "type": "shell",
    "command": "agent-skill-check scan . --format sarif > agent-skill-check.sarif",
    "problemMatcher": []
  }]
}
```

## JetBrains IDEs

Create an External Tool with `agent-skill-check` as the program and
`scan $FilePath$ --format sarif` as arguments, then open the output with a SARIF
viewer plugin. For project-wide checks, run the command in a terminal or CI job
and attach the SARIF/JUnit artifact.
