## Summary

- What does this PR change and why?

## Verification Checklist

- [ ] `python -B -X utf8 -m unittest discover -s tests -v` passes with 0 failures
- [ ] `python -B -X utf8 -m drift_radar benchmark` maintains `100.0%` Precision/Recall/F1 and `0` negative false positives
- [ ] Graceful fallback preserved when optional dependencies (`z3`, `tree-sitter`, `sqlglot`, `openpyxl`, `python-docx`, `pymupdf`, `fastapi`) are absent
- [ ] Documentation / manuals updated if CLI flags, `.driftradar.yaml`, or API endpoints changed
