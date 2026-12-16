"""Free CLI. The workspace is always the launch directory."""
import sys
from .scanner import scan
from . import NAME


def main():
    args = sys.argv[1:]
    if args in (['--help'], ['-h']):
        print('openaudit-'+NAME+' [--sarif|--json'+('|--serve' if NAME=='agentgate' else '')+']')
        print('Reviews the current trusted workspace. Exit 0 pass, 1 findings above gate, 2 incomplete.')
        return 0
    if NAME == 'agentgate' and args == ['--serve']:
        import os
        for name in ("OPENAUDIT_LICENSE_KEY", "POLAR_LICENSE_KEY"):
            os.environ.pop(name, None)
        from .mcp import serve
        return serve()
    if args not in ([], ['--json'], ['--sarif']):
        print('Unsupported argument', file=sys.stderr)
        return 2
    try:
        result = scan()
        if args == ['--sarif']:
            print(result.sarif().decode())
        elif args == ['--json']:
            from .safety import encoded
            print(encoded(result.counts()).decode())
        else:
            import os
            print(result.markdown(licensed=bool(os.environ.get('POLAR_LICENSE_KEY'))))
        return int(bool(result.blocked()))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, IndexError, RecursionError):
        print('INCOMPLETE. Review local evidence freshness, supported formats, opt-in and file limits.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
