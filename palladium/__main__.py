import os
import sys

if sys.platform != "linux":
    sys.exit("Palladium requires Linux.")
if os.geteuid() == 0:
    sys.exit("Start Palladium as your normal desktop user.")

from .ui import main

main()
