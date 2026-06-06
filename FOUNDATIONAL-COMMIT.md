# Foundational Commit Baseline

> **THE COMMIT THIS FILE WAS CREATED IN IS THE VIRTUALLY BUG-FREE AND MOST DEVELOPED/STABLE VERSION OF PRY**, except for URLs not being displayed properly in GET requests (in proxy + maybe repeater/intruder).

This commit marks the foundational baseline of the Pry project. If issues arise in future development, this commit serves as the stable reference point to revert to.

## Known Issues at Baseline

- **URL Parameter Truncation**: GET request URLs in the proxy (and possibly repeater/intruder) request display areas are not correctly including the full URL — query parameters are being cut off. This is the sole known issue at this baseline.

## Purpose

This marker exists to:
1. Clearly identify the last known stable state of the codebase
2. Provide a git reference point for reverting if future changes introduce regressions
3. Document the single known bug that existed at this baseline