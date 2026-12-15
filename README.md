# 2nr 2.1.18 - login/register error patch

Symptom: `java.lang.IllegalStateException: Expected BEGIN_OBJECT but was STRING at line 1 column 1 path $` on sign up / log in.

## Cause
`ApiCallUseCase.access$getErrorBody` parses every HTTP error body with `Gson.fromJson(body, ApiErrorModel)`.
When the server (`api.2nr.xyz`) answers with a non-JSON body (e.g. a Cloudflare HTML block page, 403), Gson throws and
the `catch` shows `Throwable.getMessage()` verbatim to the user.

## Patch (cosmetic, 4 bytes)
In that catch block, `if-nez v8, :use_message` -> `nop nop`, so the app's own fallback string ("Unknown error") is shown.
It does **not** change what the server answers: if the request is blocked server-side, login still fails.

## Use
```
pip install cryptography
python3 tools/patch_2nr.py original.xapk patched.xapk   # creates signing-key.pem/cert on first run (keep them, never commit)
```
Re-signs all splits (v1+v2, zipaligned). Uninstall the original first; Google sign-in will not work with a re-signed build.

`tools/dexlib.py`, `dexdis.py`, `arsc.py`: small dex/arsc readers used for the analysis.
