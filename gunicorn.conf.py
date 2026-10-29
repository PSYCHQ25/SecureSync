import os
import multiprocessing

port = os.environ.get("PORT", "5001")
bind = f"0.0.0.0:{port}"
# Render Free Web Services have a 512 MB memory ceiling.
# Spawning 4 workers consumes ~380 MB baseline RAM, causing out-of-memory crashes
# during large 100 MB file uploads. 2 workers reserve >320 MB for file processing.
workers = int(os.environ.get("WEB_CONCURRENCY", 2))
worker_class = "sync"
timeout = 120
keepalive = 5
accesslog = "-"
errorlog = "-"
loglevel = "info"
