# VibeShield (Python)

Runtime security engine for AI-generated FastAPI/Flask applications.

```bash
pip install vibeshield-core            # core
pip install "vibeshield-core[fastapi]" # or [flask]
```

```python
from vibeshield import VibeShieldASGIMiddleware, safe_json_parse, enforce_safe_url, safe_exec
```

Full documentation: https://github.com/NurhatMentes/vibeshield
