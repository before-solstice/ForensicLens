"""Run separately on a desktop with Tk. Test success, failure and retry."""
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from forensic_lens.gui import ForensicLensGUI


def check_desktop():
    with tempfile.TemporaryDirectory() as temp, patch("tkinter.messagebox.showerror") as error:
        root = Path(temp)
        app = ForensicLensGUI()
        app.withdraw()
        bad = root / "invalid.dd"
        bad.write_bytes(bytes(512))
        completed = []
        errors = []
        app.report_callback_exception = lambda typ, exc, tb: (errors.append(exc), app.quit())

        def run(index):
            app._demo()
            if index == 1:
                app.image_var.set(str(bad))
            if index == 2:
                app.keyword_var.set("upload，svc_backup")
            app.out_var.set(str(root / f"case_{index}"))
            app.run_btn.invoke()
            app.after(50, poll, index)

        def poll(index):
            if app.run_btn.instate(["disabled"]):
                app.after(50, poll, index)
                return
            if index == 1:
                assert error.call_count == 1 and app.case_data is None
                assert app.report_btn.instate(["disabled"])
            else:
                assert app.case_data and app.case_data["acquisition"]["verified"]
                assert len(app.case_data["keyword_hits"]) == (9 if index == 0 else 3)
                for tab in app.tabs.values():
                    assert tab.get("1.0", "end").strip()
                assert app.report_btn.instate(["!disabled"])
                with patch("os.startfile", create=True) as show:
                    app.folder_btn.invoke()
                    show.assert_called_once_with(root / f"case_{index}")
                with patch("webbrowser.open") as launch:
                    app.report_btn.invoke()
                    launch.assert_called_once()
            completed.append(index)
            if index < 2:
                run(index + 1)
            else:
                app.quit()

        app.after(0, run, 0)
        app.after(20000, app.quit)
        app.mainloop()
        app.destroy()
        if errors:
            raise errors[0]
        assert completed == [0, 1, 2], completed
        print("GUI PASS: sample, five tabs, report action, invalid volume, retry, custom keywords")


if __name__ == "__main__":
    check_desktop()
