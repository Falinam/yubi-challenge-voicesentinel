"""Read-only, allowlisted benchmark snapshots for the local dashboard."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
REPORTS = ('benchmark.json','twin_benchmark.json','verification.json','verification_depth10.json','ml_benchmark.json','drift_benchmark.json','drift_benchmark_100k.json','twin_benchmark_seed789.json','verification_depth12.json','stress_benchmark.json','stress_benchmark_100k.json','stress_benchmark_1m.json','phase17_hardened.json','phase17_hardened_100k.json','phase17_hardened_1m.json','phase17_http.json')
def snapshots(root=ROOT):
    result = {}
    for name in REPORTS:
        try:
            path = root / name
            if path.stat().st_size > 2_000_000:
                raise ValueError('Report exceeds size limit')
            data = json.loads(path.read_text(encoding='utf-8'), parse_constant=lambda x: (_ for _ in ()).throw(ValueError('Nonfinite number')))
            if not isinstance(data, dict): raise ValueError('Expected JSON object')
            result[name] = {'status':'available','data':data}
        except FileNotFoundError:
            result[name] = {'status':'missing'}
        except (OSError, ValueError, RecursionError):
            result[name] = {'status':'invalid'}
    return result
