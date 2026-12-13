from app import app, db, KanbanList
from waitress import create_server
import webbrowser

def initialize():
    with app.app_context():
        db.create_all()
        if not KanbanList.query.first():
            for i, name in enumerate(["Zu erledigen", "In Arbeit", "Erledigt"]):
                db.session.add(KanbanList(position=i, name=name))
            db.session.commit()

if __name__ == "__main__":
    initialize()
    server = create_server(app, host="127.0.0.1", port=0, threads=1)
    url = f"http://127.0.0.1:{server.effective_port}/"
    print("StundenplanTool offline", url, "\nZum Beenden Strg+C drücken.", flush=True)
    webbrowser.open(url)
    server.run()
