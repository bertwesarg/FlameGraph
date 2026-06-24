#!/usr/bin/env python

#
# SPDX-FileCopyrightText: (c) 2026 Technische Universität Dresden <tu-dresden.de>
#
# SPDX-License-Identifier: BSD-3-Clause
#

import otf2
from otf2.enums import Type
import sys
from dataclasses import dataclass

TIMER_GRANULARITY = 1000000

current_ts = 0
def t(duration = 0):
    global current_ts
    return int(round(ts * TIMER_GRANULARITY))

@dataclass
class Thread:
    writer: object
    timestamp: int = 0

with otf2.writer.open(sys.argv[1], timer_resolution=TIMER_GRANULARITY) as trace:

    pids = dict()
    tids = dict()
    functions = dict()
    groups = dict()

    host = trace.definitions.system_tree_node("host")

    for line in sys.stdin:
        pid, comm, tid, bt, count = line.rstrip().split("\x1e")
        try:
            pid = int(pid)
        except:
            pid = 0
        tid = int(tid)
        count = int(count)

        if len(comm) == 0:
            comm = "Process"

        if pid not in pids:
            pids[pid] = trace.definitions.location_group(f"{comm} {pid}", system_tree_parent=host)
        process = pids[pid]

        if (pid, tid) not in tids:
            tids[(pid, tid)] = Thread(trace.event_writer(f"Thread {tid}", group=process))
        thread = tids[(pid, tid)]

        bt = bt.split("\x1c")
        if len(bt[0]) == 0:
            bt = bt[1:]

        # build up stack
        for stack in bt:
            group = "app"
            if len(stack.split("\x1d")) == 2:
                group = stack.split("\x1d")[1]
                stack = stack.split("\x1d")[0]

            if stack not in functions:
                functions[stack] = trace.definitions.region(stack)

            if group is not None:
                if group not in groups:
                    groups[group] = set()
                groups[group].add(functions[stack])

            thread.writer.enter(thread.timestamp * TIMER_GRANULARITY, functions[stack])

        thread.timestamp += count

        # tear down stack
        for stack in bt[::-1]:
            if len(stack.split("\x1d")) == 2:
                stack = stack.split("\x1d")[0]

            thread.writer.leave(thread.timestamp * TIMER_GRANULARITY, functions[stack])

    for group in groups.keys():
        trace.definitions.group(group,
                                otf2.GroupType.REGIONS,
                                otf2.Paradigm.UNKNOWN,
                                otf2.GroupFlag.NONE,
                                list(groups[group]))
