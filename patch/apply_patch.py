#!/usr/bin/env python3
"""Hook fix.nr.RetryInterceptor into the app's OkHttp client.

Usage: apply_patch.py <apktool-decoded-dir>

Fails loudly (non-zero exit) if the expected code is not found, so a CI run can
never silently produce an unpatched APK.
"""
import pathlib
import re
import shutil
import sys


def main(root: str) -> None:
    root = pathlib.Path(root)
    here = pathlib.Path(__file__).resolve().parent

    found = sorted(root.glob("smali*/pl/rs/sip/softphone/newapp/injection/NetworkModule.smali"))
    if len(found) != 1:
        sys.exit(f"ERROR: expected exactly one NetworkModule.smali, found {len(found)}")
    target = found[0]
    text = target.read_text(encoding="utf-8")

    if "Lfix/nr/RetryInterceptor;" in text:
        print("NetworkModule.smali already patched - nothing to do")
        return

    pattern = re.compile(
        r"[ \t]*invoke-virtual \{(?P<builder>v\d+), (?P<itc>v\d+)\}, "
        r"Lokhttp3/OkHttpClient\$Builder;->addNetworkInterceptor\(Lokhttp3/Interceptor;\)"
        r"Lokhttp3/OkHttpClient\$Builder;[ \t]*\n\s*move-result-object (?P<res>v\d+)[ \t]*\n"
    )
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        sys.exit(
            "ERROR: could not find exactly one addNetworkInterceptor(...) + move-result-object "
            f"in {target} (found {len(matches)}). Inspect the file and adjust the pattern."
        )
    m = matches[0]
    itc, res = m.group("itc"), m.group("res")  # itc (logging interceptor) is dead after the call

    insert = (
        "\n"
        "    # --- 2nr-fix: transient-failure retry for auth/login and config ---\n"
        f"    new-instance {itc}, Lfix/nr/RetryInterceptor;\n"
        f"    invoke-direct {{{itc}}}, Lfix/nr/RetryInterceptor;-><init>()V\n"
        f"    invoke-virtual {{{res}, {itc}}}, Lokhttp3/OkHttpClient$Builder;->addInterceptor(Lokhttp3/Interceptor;)Lokhttp3/OkHttpClient$Builder;\n"
        f"    move-result-object {res}\n"
        "    # --- end 2nr-fix ---\n\n"
    )
    target.write_text(text[: m.end()] + insert + text[m.end():], encoding="utf-8")

    smali_root = next(p for p in target.parents if p.name.startswith("smali"))
    dest = smali_root / "fix" / "nr" / "RetryInterceptor.smali"
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(here / "smali" / "fix" / "nr" / "RetryInterceptor.smali", dest)
    print(f"patched {target.relative_to(root)}")
    print(f"added   {dest.relative_to(root)}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
