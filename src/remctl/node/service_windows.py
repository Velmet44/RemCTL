from __future__ import annotations

import logging
import sys

logger = logging.getLogger(__name__)


def install_service() -> None:
    if sys.platform != "win32":
        raise NotImplementedError("Windows service installation is only available on Windows")
    try:
        import servicemanager
        import win32event
        import win32service
        import win32serviceutil
    except ImportError as e:
        raise ImportError("pywin32 is required for Windows service support") from e

    class RemCtlService(win32serviceutil.ServiceFramework):
        _svc_name_ = "RemCtlNode"
        _svc_display_name_ = "RemCTL Node Agent"
        _svc_description_ = "Secure LAN-based remote PC control agent"

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self.hWaitStop = win32event.CreateEvent(None, 0, 0, None)

        def SvcStop(self):  # noqa: N802
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self.hWaitStop)

        def SvcDoRun(self):  # noqa: N802
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            import asyncio

            from remctl.node.daemon import run_daemon
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(run_daemon())
            except Exception as e:
                servicemanager.LogErrorMsg(str(e))
            finally:
                loop.close()

    try:
        win32serviceutil.InstallService(
            None,
            RemCtlService._svc_name_,
            RemCtlService._svc_display_name_,
            description=RemCtlService._svc_description_,
        )
        print(f"Service '{RemCtlService._svc_name_}' installed successfully")
    except Exception as e:
        print(f"Failed to install service: {e}", file=sys.stderr)
        sys.exit(1)


def uninstall_service() -> None:
    if sys.platform != "win32":
        raise NotImplementedError("Windows service uninstallation is only available on Windows")
    try:
        import win32serviceutil
    except ImportError as e:
        raise ImportError("pywin32 is required for Windows service support") from e

    try:
        win32serviceutil.RemoveService("RemCtlNode")
        print("Service 'RemCtlNode' uninstalled successfully")
    except Exception as e:
        print(f"Failed to uninstall service: {e}", file=sys.stderr)
        sys.exit(1)
