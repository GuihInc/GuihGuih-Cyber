"""Stand-in for the PE worker that takes the file and never answers (a parser stuck on a hostile file).

Lives in its own module so the spawned child process can import it by name.
"""

import time


def hang_worker(connection):
    connection.recv_bytes()
    time.sleep(120)
