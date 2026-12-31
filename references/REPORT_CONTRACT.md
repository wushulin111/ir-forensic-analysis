# 报告契约 v2.1 本地预览

沿用 v2 标识。6.1.1 新增 coverage.executed，有限线索使用 limited。verdict.score_applicable 为 false 时 threat_level 为 unknown，rule_level 仅作规则结果留存。维度枚举扩展为 15 个，支持 info、macOS 及时间未知。只将有输入且执行过的维度列为 complete。
coverage.dimensions 与 parsers 分开记录，未覆盖和未校验属于合法状态。has_c2 为 false 表示尚未证实。威胁等级取总分档位与单项最高等级中较高者。
JSON 校验结果由 jsonschema 实际计算。下方结构与 report.schema.json 一致。历史事件另存 history.jsonl，通过 E 编号连接 reconstruction.json。

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "IR Forensic Analysis Report",
  "version": "2.1.0",
  "type": "object",
  "required": [
    "schema",
    "meta",
    "verdict",
    "findings",
    "iocs",
    "timeline",
    "coverage",
    "self_check"
  ],
  "properties": {
    "schema": {
      "type": "string",
      "const": "ir-forensic-analysis-report-v2"
    },
    "meta": {
      "type": "object",
      "required": [
        "analysis_time",
        "source_type",
        "hostname",
        "os"
      ],
      "properties": {
        "analysis_time": {
          "type": "string",
          "format": "date-time"
        },
        "source_type": {
          "type": "string",
          "enum": [
            "linux",
            "windows",
            "unknown",
            "macos"
          ]
        },
        "hostname": {
          "type": "string"
        },
        "ip_addresses": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "os": {
          "type": "string"
        },
        "collection_time": {
          "type": [
            "string",
            "null"
          ]
        }
      }
    },
    "verdict": {
      "type": "object",
      "required": [
        "threat_score",
        "threat_level",
        "max_severity",
        "has_c2",
        "has_backdoor",
        "has_persistence",
        "has_lateral"
      ],
      "properties": {
        "threat_score": {
          "type": "number",
          "minimum": 0
        },
        "threat_level": {
          "type": "string",
          "enum": [
            "unknown",
            "low",
            "medium",
            "high",
            "critical"
          ]
        },
        "max_severity": {
          "type": "string",
          "enum": [
            "none",
            "low",
            "medium",
            "high",
            "critical"
          ]
        },
        "has_c2": {
          "type": "boolean"
        },
        "has_backdoor": {
          "type": "boolean"
        },
        "has_persistence": {
          "type": "boolean"
        },
        "has_lateral": {
          "type": "boolean"
        },
        "has_ransomware": {
          "type": "boolean"
        },
        "ransomware_family": {
          "type": "string"
        },
        "has_supply_chain_risk": {
          "type": "boolean"
        },
        "dwell_time_hours": {
          "type": "number",
          "minimum": 0
        }
      }
    },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": [
          "id",
          "dimension",
          "severity",
          "confidence",
          "title"
        ],
        "properties": {
          "id": {
            "type": "string",
            "pattern": "^F\\d{3,}$"
          },
          "dimension": {
            "type": "string",
            "enum": [
              "process",
              "persistence",
              "account",
              "network",
              "webshell",
              "injection",
              "lateral",
              "advanced",
              "signature",
              "packer",
              "ransomware",
              "browser",
              "artifact",
              "evtx",
              "silverfox"
            ]
          },
          "severity": {
            "type": "string",
            "enum": [
              "low",
              "medium",
              "high",
              "critical",
              "info"
            ]
          },
          "confidence": {
            "type": "string",
            "enum": [
              "low",
              "medium",
              "high"
            ]
          },
          "title": {
            "type": "string"
          },
          "detail": {
            "type": "string"
          },
          "attck_ids": {
            "type": "array",
            "items": {
              "type": "string"
            }
          },
          "tags": {
            "type": "array",
            "items": {
              "type": "string"
            }
          },
          "ioc": {
            "type": "array",
            "items": {
              "type": "string"
            }
          }
        }
      }
    },
    "iocs": {
      "type": "object",
      "required": [
        "ips",
        "domains",
        "file_hashes",
        "file_paths",
        "mutexes",
        "ports"
      ],
      "properties": {
        "ips": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "domains": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "file_hashes": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "file_paths": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "mutexes": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "ports": {
          "type": "array",
          "items": {
            "type": "integer"
          }
        },
        "ransom_note_files": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "encrypted_extensions": {
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      }
    },
    "timeline": {
      "type": "array",
      "items": {
        "type": "object",
        "required": [
          "phase",
          "event",
          "confidence",
          "timestamp",
          "source"
        ],
        "properties": {
          "phase": {
            "type": "string",
            "enum": [
              "recon",
              "initial_access",
              "execution",
              "persistence",
              "privilege_escalation",
              "defense_evasion",
              "credential_access",
              "lateral_movement",
              "c2",
              "exfiltration",
              "impact"
            ]
          },
          "event": {
            "type": "string"
          },
          "attck_id": {
            "type": "string"
          },
          "confidence": {
            "type": "string",
            "enum": [
              "low",
              "medium",
              "high"
            ]
          },
          "cause": {
            "type": "string",
            "description": "本事件的原因/前因"
          },
          "effect": {
            "type": "string",
            "description": "本事件导致的后果"
          },
          "chain_evidence": {
            "type": "string",
            "enum": [
              "time_overlap",
              "process_parent",
              "network_same_session",
              "file_same_hash",
              "none"
            ]
          },
          "chain_score": {
            "type": "number",
            "minimum": 0,
            "maximum": 1,
            "description": "0.0=独立 0.5=弱关联 0.8=强因果"
          },
          "timestamp": {
            "type": [
              "string",
              "null"
            ]
          },
          "source": {
            "type": "string"
          }
        }
      }
    },
    "coverage": {
      "type": "object",
      "required": [
        "total_files",
        "analyzed_files",
        "dimensions_complete"
      ],
      "properties": {
        "total_files": {
          "type": "integer"
        },
        "analyzed_files": {
          "type": "integer"
        },
        "skipped_files": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "dimensions_complete": {
          "type": "array",
          "items": {
            "type": "string",
            "enum": [
              "process",
              "persistence",
              "account",
              "network",
              "webshell",
              "injection",
              "lateral",
              "advanced",
              "signature",
              "packer",
              "ransomware",
              "browser",
              "artifact",
              "evtx",
              "silverfox"
            ]
          }
        }
      }
    },
    "config_risks": {
      "type": "array",
      "items": {
        "type": "object",
        "required": [
          "priority",
          "risk",
          "detail"
        ],
        "properties": {
          "priority": {
            "type": "string",
            "enum": [
              "P0",
              "P1",
              "P2",
              "P3"
            ]
          },
          "risk": {
            "type": "string"
          },
          "detail": {
            "type": "string"
          }
        }
      }
    },
    "actions": {
      "type": "object",
      "properties": {
        "critical": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "high": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "medium": {
          "type": "array",
          "items": {
            "type": "string"
          }
        },
        "low": {
          "type": "array",
          "items": {
            "type": "string"
          }
        }
      }
    },
    "self_check": {
      "type": "object",
      "required": [
        "all_dimensions_covered",
        "all_critical_have_attck",
        "score_calculated_by_formula",
        "ioc_extracted",
        "timeline_built",
        "coverage_table_filled",
        "json_fields_valid",
        "config_risks_listed"
      ],
      "properties": {
        "all_dimensions_covered": {
          "type": "boolean"
        },
        "all_critical_have_attck": {
          "type": "boolean"
        },
        "score_calculated_by_formula": {
          "type": "boolean"
        },
        "ioc_extracted": {
          "type": "boolean"
        },
        "timeline_built": {
          "type": "boolean"
        },
        "timeline_has_causal_chain": {
          "type": "boolean"
        },
        "dwell_time_calculated": {
          "type": "boolean"
        },
        "coverage_table_filled": {
          "type": "boolean"
        },
        "json_fields_valid": {
          "type": "boolean"
        },
        "config_risks_listed": {
          "type": "boolean"
        }
      }
    }
  }
}
```
