# Target is controlled only by `.env`

This build removes project-specific hardcoded target checks from runtime code.

## Required settings

```env
ALISX_TARGET_URL=https://your-target.example
ALISX_TARGET_DOMAINS=your-target.example,api.your-target.example
```

All target filtering/navigation should use:

- `alisx.core.config.SafetyConfig.target_url`
- `alisx.core.config.SafetyConfig.target_domains`
- `alisx.core.targeting.target_url()`
- `alisx.core.targeting.target_domains()`
- `alisx.core.targeting.is_target_url(url)`
- `alisx.core.targeting.primary_base_url()`

## Rule for future code

Do not write project-specific domains in runtime code.
Use semantic patterns instead:

- `wallet`, `account`, `session`, `billing`, `graphql`, `profile`
- role/state families
- target profile packs selected by current `.env` domains

## Chrome launch example

```powershell
$target = $env:ALISX_TARGET_URL
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="C:\alis_profiles\attacker" --new-window $target
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9333 --user-data-dir="C:\alis_profiles\victim" --new-window $target
```
