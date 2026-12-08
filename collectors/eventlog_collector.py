import platform
import subprocess
import json


def collect_windows_events(limit=150):
    """
    Read a bounded sample of System and Application event records using a fixed
    PowerShell query. Security log access is not attempted automatically because
    it commonly requires elevated privileges and can contain sensitive records.
    """
    if platform.system() != "Windows":
        return {"items": [], "error": "Windows Event Logs are available only on Windows."}

    script = r"""
$ErrorActionPreference = 'SilentlyContinue'
$logs = @('System','Application')
$out = @()
foreach ($log in $logs) {
  $events = Get-WinEvent -LogName $log -MaxEvents 75 -ErrorAction SilentlyContinue
  foreach ($e in $events) {
    $out += [PSCustomObject]@{
      log_name = $log
      time_created = if ($e.TimeCreated) { $e.TimeCreated.ToUniversalTime().ToString('o') } else { '' }
      event_id = $e.Id
      level = $e.LevelDisplayName
      provider = $e.ProviderName
      record_id = $e.RecordId
      message = (($e.Message -replace '\s+', ' ').Trim())
    }
  }
}
$out | ConvertTo-Json -Depth 3 -Compress
"""
    try:
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=25, check=False
        )
        if completed.returncode != 0 and not completed.stdout.strip():
            return {"items": [], "error": (completed.stderr.strip() or "PowerShell event query failed.")[:500]}
        raw = completed.stdout.strip()
        if not raw:
            return {"items": [], "error": "No readable System/Application events returned."}
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return {"items": parsed[:limit], "error": None}
    except subprocess.TimeoutExpired:
        return {"items": [], "error": "Windows event query timed out."}
    except (OSError, json.JSONDecodeError) as exc:
        return {"items": [], "error": str(exc)[:500]}
