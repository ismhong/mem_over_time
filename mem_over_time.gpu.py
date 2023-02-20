#!/usr/bin/env python3
from perfetto.trace_processor import TraceProcessor, TraceProcessorConfig
from bisect import bisect_left
import matplotlib.pyplot as plt
import sys
from alive_progress import alive_bar
import os
import gc
import re

ts_filter = int(float(os.getenv("TS_FILTER", default=1e9)))
threshold_filter = int(float(os.getenv("THRESHOLD_KB_FILTER", default=0)))
remove_renderer_id = re.compile(r"--renderer-client-id=[0-9]*")

# An example of drawing memory stats from perfetto traces
# Proof of concept/exploratory
print("Opening: "+sys.argv[1])
if not sys.argv[1]:
    print("No trace file argument")
    exit(0)

skip_process_filename = os.getenv("PROCESS_FILTER", default="")
skip_process = ''

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    base_path = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, relative_path)

class TraceSource:
    # _tp = TraceProcessor(file_path=sys.argv[1], config=TraceProcessorConfig(ingest_ftrace_in_raw=True, bin_path=resource_path('trace_processor_shell.gpu')))
    _tp = TraceProcessor(file_path=sys.argv[1], config=TraceProcessorConfig(ingest_ftrace_in_raw=True, bin_path='/home/ism/projects/perfetto/out/linux/trace_processor_shell'))

if os.path.exists(skip_process_filename):
    skip_process_file = open(skip_process_filename, 'r')
    skip_process_lines = skip_process_file.readlines()
    for p in skip_process_lines:
        if (type(p) != str):
            continue
        if (len(skip_process) != 0):
            skip_process += ','
        skip_process = skip_process + '"' + p.replace("\n", "") + '"'

if threshold_filter != 0:
    print("Query rss.anon+swap usage")
    usage = TraceSource._tp.query("""
        SELECT MAX((anon+swap)/1e3) as max_anon_swap_kb, p.name AS p_name
        FROM 
        (
          SELECT cv.id, cv.ts, cv.track_id, cv.value AS anon, pct.name, pct.upid,
                 LEAD(cv.value, 1, 0) OVER (PARTITION BY ts,upid) AS swap
          FROM counter_values cv
          INNER JOIN process_counter_track pct
            ON cv.track_id = pct.id
          WHERE name IN ('mem.rss.anon','mem.swap')
          ORDER BY cv.id
        )
        INNER JOIN process p
          USING(upid)
        GROUP BY p_name
    """.format(skip_process))
    for process in usage:
        if process.max_anon_swap_kb < threshold_filter and type(process.p_name) == str:
            # print("Skip ", process.p_name, " due to threshold ", threshold_filter, " > ", process.max_anon_swap_kb)
            if (len(skip_process) != 0):
                skip_process += ','
            skip_process = skip_process + '"' + process.p_name + '"'
    del usage

print("Filter out following process: ", skip_process)

# Processes to not include in analysis, may need changing for a particular CUJ
def skipProc(procName):
    skipProc = [None, "ps", "sh", "/init", "/system/bin/sh", "kthreadd", "sendevent"]
    if procName in skipProc:
        return True
    return len(sys.argv)>2 and procName not in sys.argv



######## Script logic from here onwards #######
#
#
# General approach is to extract any interesting stat into x,y data
# for matplotlib we have to pad data so there is a y data for every x
# we find. x being time in (s) and y the memory stat (OOM, RSS.File, RSS.Anon)
#
########


class HardCodedVals(object):
    _oneSecondInTraceTime = 1000000000
    _bytesInKB = 1024

# Some devices are missing even markers for start & end of process, check if this is the case and if so warn that an inaccurate heuristic will be used instead
def checkValidProcStartEnd():
    processes = TraceSource._tp.query('select end_ts, start_ts from process')
    seenNonNull = False
    for row in processes:
        if row.end_ts is None:
            continue
        seenNonNull = True
        break
    if seenNonNull:
        print("Found valid data for process start and end")
    else:
        print("\n\n\nWARNING: Trace does not contain valid start and end data for processes, will use inaccurate heuristic to backfill, data not trustworthy\n\n\n")
        input("Press Enter to continue...")
    return seenNonNull


missingProcEndAndStart = not (checkValidProcStartEnd())

# First find the earliest time stamp in the trace and we will subtract this from all time values we get out of trace
def earliestTimeStamp():
    qf_startTs = TraceSource._tp.query('select ts from counter order by ts asc limit 1')
    earliestTS = 0
    for row in qf_startTs:
        earliestTS=int(row.ts)
    return earliestTS

# Used everywhere
baseTs = earliestTimeStamp()

# Helper to move into seconds time base from trace event time stamps
def chartTimeInSeconds(val):
    return float(int(val)-int(baseTs))/HardCodedVals._oneSecondInTraceTime

# And the reverse note - TraceTime in this helper does not add on base time as throughout the script data put into the maps already has base time taken off
def chartTimeToTraceTime(val):
    return val*HardCodedVals._oneSecondInTraceTime

# Get kswapd activity both in direct reclaim and in background
##########
# Mem reclaim active is 0 or 1 valued
# Multiple processes can enter direct reclaim so this is in range of 0-NUM_PROCESSES
def getMemReclaimSeries():
    q_raw_vm_scan = TraceSource._tp.query('select ts, name, cpu, utid from raw where name like "mm_vmscan_%" order by ts')
    kswapActive = 0
    directReclaim = 0
    x = list([0])
    ySwapActive = list([0])
    yDirectReclaim = list([0])
    for row in q_raw_vm_scan:
        # We want a slope on the line chart so we can tell the direction of the line, we enter an extra data point 1 second before to create the slope
        # This also prevents long sloping lines which stretch from whenever the previous OOM change was for this process
        x.append(chartTimeInSeconds(row.ts-1))
        ySwapActive.append(kswapActive)
        yDirectReclaim.append(directReclaim)
        if (row.name == "mm_vmscan_kswapd_wake"):
            kswapActive = 1
        if (row.name == "mm_vmscan_kswapd_sleep"):
            kswapActive = 0
        if (row.name == "mm_vmscan_direct_reclaim_begin"):
            directReclaim += 1
        if (row.name == "mm_vmscan_direct_reclaim_end"):
            directReclaim -= 1
        x.append(chartTimeInSeconds(row.ts))
        ySwapActive.append(kswapActive)
        yDirectReclaim.append(directReclaim)
    ys = list()
    ys.append(ySwapActive)
    ys.append(yDirectReclaim)
    labels = ["KSwap Active", "# of Procs in Direct Reclaim"]
    i = 0
    fig = None
    for y in ys:
        fig = plt.figure("KSwapd0 Activity")
        plt.plot(x,y, label=labels[i],picker=True)
        i = i+1
    plt.legend(loc='upper right', bbox_to_anchor=(1.1, 1), fontsize=8)
    return x, ys, fig


def getOOMAdjSeries():
    # Get all the counter tracks for oom_score_adj, that their pid is (from trace perspective) and their process name
    q_upidOOMTracks = TraceSource._tp.query('select track_id, uniq_pid, (select name from process where uniq_pid=upid) as name from (select "oom_score_adj", id as track_id,  upid as uniq_pid  from process_counter_track where name = "oom_score_adj") where name not in ({})'.format(skip_process))
    # Fill counters with counters[process][timestamp]=oom_score_adj
    # Fill allTS with any time stamp seen as we need to populate y=f(x) for every x value
    counters = dict()
    allTs = set()

    procs = dict()
    for row in q_upidOOMTracks:
        pname = remove_renderer_id.sub("", str(row.name))
        if row.name not in procs:
            procs[pname] = [[str(row.track_id)], [row.uniq_pid]]
        else:
            procs[pname][0].append(str(row.track_id))
            procs[pname][1].append(row.uniq_pid)

    print("Process OOMAdjSeries")
    with alive_bar(len(procs)) as bar:
        for pname in procs:
            bar()
            if skipProc(pname):
                continue

            # if we don't have process end data first find the last memory value entry and oom entry for this uniq_pid, we only need these variables if missingProcEndAndStart is true
            lastRSsTs = 0
            lastOomAdjTs = 0
            if missingProcEndAndStart:
                for uniq_pid in procs[pname][1]:
                    q_lastTSProcStat = TraceSource._tp.query("select ts from counter_values where track_id=(select id from process_counter_track where name is \"mem.rss.file\" and upid is {}) order by ts desc limit 1".format(uniq_pid))
                    for lastTSRow in q_lastTSProcStat:
                        lastRSsTs = lastTSRow.ts
                    q_lastOOMAdj = TraceSource._tp.query("select value, ts from counter_values where track_id={} AND ts > 0 order by ts desc limit 1".format(row.track_id))
                    for lastOOMRow in q_lastOOMAdj:
                        lastOomAdjTs = lastOOMRow.ts

            q_oomEventResults = TraceSource._tp.query("select value, ts from counter_values where track_id in ({}) AND ts > 0 order by ts asc".format(','.join(procs[pname][0])))
            for oomEventRow in q_oomEventResults:
                if not pname in counters:
                    counters[pname] = {}
                counters[pname][str(int(oomEventRow.ts)-baseTs)] = int(oomEventRow.value)
                allTs.add(int(oomEventRow.ts)-baseTs)
                # Here is the heuristic to fix missing process end data
                if missingProcEndAndStart and int(oomEventRow.ts) == int(lastOomAdjTs):
                    lastEventTime = lastRSsTs
                    if lastRSsTs < lastOomAdjTs:
                        lastEventTime = lastOomAdjTs
                    counters[pname][str(int(lastEventTime+100)-baseTs)] = 1500
                    allTs.add(int(lastEventTime+100)-baseTs)

        # Find process end time - this is where we don't use the heuristic because we have process end data, we make process end = oom 1500 category (aka dead)
        q_endTime = TraceSource._tp.query("select name, end_ts from process where end_ts > 0 and name not in ({})".format(skip_process))
        for endRow in q_endTime:
            if not endRow.name in counters:
                continue
            pname = remove_renderer_id.sub("", str(endRow.name))
            allTs.add(int(endRow.end_ts)-baseTs)
            counters[pname][str(int(endRow.end_ts)-baseTs)] = 1500
    # Create matplot data
    x = []
    ys = []
    filler = {}
    # Visualisation trick add a timestamp before each oom event to make instantaneous change of OOM value slopes instead of vertical lines (to show the transition)
    slopedTSViz = []
    for ts in sorted(allTs):
        slopedTSViz.append(ts-(HardCodedVals._oneSecondInTraceTime))
        slopedTSViz.append(ts)

    # Create x data (s) based
    for ts in sorted(slopedTSViz):
        x.append(float(ts)/HardCodedVals._oneSecondInTraceTime)

    ordered = list(counters.keys())
    ordered.sort(key= lambda process:max(map(lambda ts : int(counters[process][ts]),counters[process].keys())),reverse=True)

    # create y data arrays and labels

    print("Create OOMAdjSeries")
    with alive_bar(len(ordered)) as bar:
        labels = []
        for process in ordered:
            bar()
            y = []
            value = 1500 # special val
            labels.append(str(process))
            for ts in sorted(slopedTSViz):
                if str(ts) in counters[process]:
                    filler[process] = counters[process][str(ts)]
                if process in filler:
                    value = filler[process]
                y.append(value)
                counters[process][str(ts)] = value
            ys.append(y)
    del filler, q_upidOOMTracks, q_oomEventResults, q_endTime
    gc.collect()
    return labels, x, ys, sorted(slopedTSViz), counters


def getSeriesForStat(statName):
    # Find the counter tracks for each uniq_pid for each process name and this particular stat
    q_upidRSS = TraceSource._tp.query('select track_id, uniq_pid, (select name from process where uniq_pid=upid) as name from (select "'+statName+'", id as track_id,  upid as uniq_pid  from process_counter_track where name = "'+statName+'") where name not in ('+skip_process+')')
    # Fill counters with counters[process][timestamp]=stat value
    # Fill allTS with any time stamp seen as we need to populate y=f(x) for every x value of every process to graph it
    counters = dict()
    zeroed = dict()
    allTs = set()

    procs = dict()
    for row in q_upidRSS:
        if row.name is None:
            continue
        pname = remove_renderer_id.sub("", str(row.name))
        if row.name not in procs:
            procs[pname] = [[str(row.track_id)], [row.uniq_pid]]
        else:
            procs[pname][0].append(str(row.track_id))
            procs[pname][1].append(row.uniq_pid)
    # Debug information for merging track_id query by process name
    # for p in procs:
        # print(p[:64], "with track_id: ", ','.join(procs[p][0]))

    print("Process SeriesForStat: " + statName, ", ts_filter: ", ts_filter)
    with alive_bar(len(procs)) as bar:
        for pname in procs:
            bar()
            if skipProc(pname):
                continue
            q_counterResult = TraceSource._tp.query("select value, ts from counter_values where track_id in ({}) AND ts > 0 order by ts asc".format(','.join(procs[pname][0])))
            prev_ts = 0
            prev_ts_ns = 0
            for counterRow in q_counterResult:
                if not pname in counters:
                    counters[pname] = {}

                # cur_ts = int(counterRow.ts/HardCodedVals._oneSecondInTraceTime)
                cur_ts = int(counterRow.ts/ts_filter)
                if prev_ts == cur_ts:
                    if missingProcEndAndStart:
                        allTs.remove(int(prev_ts_ns-100)-baseTs);
                        del counters[pname][str(int(prev_ts_ns)-baseTs)]
                    allTs.remove(int(prev_ts_ns)-baseTs);
                prev_ts = cur_ts
                prev_ts_ns = counterRow.ts

                counters[pname][str(int(counterRow.ts)-baseTs)] = int(counterRow.value)
                if missingProcEndAndStart:
                    allTs.add(int(counterRow.ts-100)-baseTs)
                allTs.add(int(counterRow.ts)-baseTs)
                # print("Add ", pname, ", x: ", (int(counterRow.ts)-baseTs)/ts_filter, ", y: ", int(counterRow.value))
            # Heuristic to cope with missing data, this is not complete and should check when the last oom event happened as we should pad to the last memory stat and to the last oom_adj respectively (or devices should fix their kernel counters...)
            if missingProcEndAndStart:
                for uniq_pid in procs[pname][1]:
                    q_lastTSProcStat = TraceSource._tp.query("select ts from counter_values where track_id=(select id from process_counter_track where name is \"mem.rss\" and upid is {}) order by ts desc limit 1".format(uniq_pid))
                    # print("Missing process using last memory stat event instead for {}".format(pname))
                    for lastTSRow in q_lastTSProcStat:
                        allTs.add(int(lastTSRow.ts)-baseTs)
                        if not pname in counters:
                            counters[pname] = {}
                        counters[pname][str(int(lastTSRow.ts+100)-baseTs)] = 0
                        zeroed[pname] = 1
                        allTs.add(int(lastTSRow.ts+100)-baseTs)
            if None in counters:
                exit(1)

        # Find process end time and create a zero value event for it e.g. process is gone and now takes no memory (assumes stats are zero value based)
        q_endTime = TraceSource._tp.query("select name, end_ts from process where end_ts > 0 and name not in ({})".format(skip_process))
        for endRow in q_endTime:
            if not endRow.name:
                continue
            pname = remove_renderer_id.sub("", str(endRow.name))
            if len(sys.argv)>2 and endRow.name not in sys.argv:
                continue
            if not pname in counters:
                # counters[endRow.name] = {}
                continue
            allTs.add(int(endRow.end_ts)-baseTs)
            counters[pname][str(int(endRow.end_ts)-baseTs)] = 0
            zeroed[pname] = 1
    # create x, y data
    x = []
    ys = []
    filler = {}

    # create x data
    print("Add missing data for SeriesForStat: " + statName, ", ts_filter: ", ts_filter)
    for ts in sorted(allTs):
        x.append(float(ts)/HardCodedVals._oneSecondInTraceTime)
    ordered = list(counters.keys())
    ordered.sort(key= lambda process:max(map(lambda ts : int(counters[process][ts]),counters[process].keys())),reverse=True)
    # Create y data arrays and labels, fill out missing values for every time stamp e.g. x,y data padding
    labels = []
    with alive_bar(len(ordered)) as bar:
        numZeroed = 0
        for process in ordered:
            bar()
            y = []
            value = 0
            for ts in sorted(allTs):
                if str(ts) in counters[process]:
                    filler[process] = counters[process][str(ts)]
                if process in filler:
                    value = filler[process]
                floatVal = float(value)
                if (floatVal > 0):
                    floatVal = floatVal
                y.append(floatVal)
                counters[process][str(ts)] = floatVal
            if process in zeroed:
                pos = len(ys)
                numZeroed += 1
            else:
                pos = bisect_left(ys, y, hi=len(ys) - numZeroed, key=lambda y: -1 * y)
            ys.insert(pos, y)
            labels.insert(pos, str(process))
    del filler, q_upidRSS, q_counterResult, q_endTime
    gc.collect()
    return labels, x, ys, sorted(allTs), counters, zeroed

def plotOOMTransitionLineGraph(subPlot=None):
    labels, x, ys, allTS, counters = getOOMAdjSeries()
    colors = getColorsForLabel(labels)
    i = 0
    if subPlot:
        for y in ys:
            subPlot.plot(x,y, label=labels[i],picker=True, color=colors[i])
            i = i+1
        subPlot.set_title("")
    # Leaving in this else in case a standalone chart should be plotted
    else:
        plt.plot(x,ys, labels=labels,picker=True, colors=colors)
        plt.title("oom_adj")
        ax = plt.gca()
        ax.get_xaxis().get_major_formatter().set_scientific(False)
        ax.get_yaxis().get_major_formatter().set_scientific(False)
    return allTS, counters


def plotSingleProcessMemChart(tsMem, tsFile, tsOOM, tsGPU, tsUM, counterMem, counterFile, counterOOM, counterGPU, counterUM, process):
    labels, x, ys, yOOM = plotStatOneApp(tsMem, tsFile, tsOOM, counterMem, counterFile, counterOOM, process)
    if (len(tsGPU) != 0):
        ax1 = plt.gcf().add_subplot(3,1,1)
        plt.title(""+process, y=-0.01)
    else:
        ax1 = plt.gcf().add_subplot()
        plt.title(""+process)
    ax1.stackplot(x, ys, labels=labels,picker=True, pickradius=0)
    plt.gcf().legend(loc='upper right', bbox_to_anchor=(1.0, 1.0), fontsize=8)
    ax2 = ax1.twinx()
    ax2.plot(x, yOOM, color="green")
    ax2.invert_yaxis()
    ax2.set_ylim(bottom=1500)
    ax1.set_ylabel('Anon+Swap+File (MB)')
    ax1.set_xlabel("Time (s)")
    ax2.set_ylabel('OOM')
    if (len(tsGPU) != 0):
        xGPU, yGPU = plotGpuUmOneApp(tsGPU, counterGPU, process)
        ax3 = plt.gcf().add_subplot(3,1,2)
        ax3.stackplot(xGPU, yGPU, color='lightseagreen')
        ax3.set_ylabel('GPU (MB)')
        ax3.set_ylim([0, None])

        xUM, yUM = plotGpuUmOneApp(tsUM, counterUM, process)
        ax4 = plt.gcf().add_subplot(3,1,3)
        ax4.stackplot(xUM, yUM, color='salmon')
        ax4.set_ylabel('UM (MB)')
        ax4.set_ylim([0, None])


def plotTotalMemSelectedProcess(tsMem, tsFile, counterMem, counterFile, memX, subPlot=None):
    labels, x, ys, allTS, counters = getAllMemCombinedSeries(tsMem, tsFile, counterMem, counterFile)
    if subPlot:
        subPlot.stackplot(x,ys, labels=labels,picker=True, pickradius=0)
        subPlot.legend(loc='upper right', bbox_to_anchor=(1.1, 1), fontsize=8)
        subPlot.set_title("Total mem")
    else:
        plt.stackplot(x,ys, labels=labels,picker=True)
        plt.legend(loc='upper left', fontsize=8)
        plt.title("rss.file+rss.anon+swap")
        ax = plt.gca()
        ax.get_xaxis().get_major_formatter().set_scientific(False)
        ax.get_yaxis().get_major_formatter().set_scientific(False)
    return allTS, counters

def plotMemRssAnonAndSwap(subPlot=None):
    # Rss.Anon + Swap we consider (to simplify things) to be the allocations of the process
    labels, x, ys, allTS, counters = getRSSPlusSwapTraceData()
    colors = getColorsForLabel(labels)
    if subPlot:
        subPlot.stackplot(x,ys, labels=labels,picker=True, pickradius=0, colors=colors)
        if (len(sys.argv)>2):
            subPlot.legend(loc='upper left', fontsize=6)
        subPlot.set_title("mem.rss.anon+swap")
    else:
        plt.stackplot(x,ys, labels=labels,picker=True, colors=colors)
        if (len(sys.argv)>2):
            plt.legend(loc='upper left', fontsize=6)
        plt.title("swap+anon")
        ax = plt.gca()
        ax.get_xaxis().get_major_formatter().set_scientific(False)
        ax.get_yaxis().get_major_formatter().set_scientific(False)
    return allTS, counters

colorsUnified = {}

colorChoice = plt.cm.tab10.colors+plt.cm.Dark2.colors+plt.cm.Set1.colors+plt.cm.Set2.colors


def getColorsForLabel(labels):
    c = []
    for i in range(len(labels)):
        if labels[i] not in colorsUnified:
            colorsUnified[labels[i]] = colorChoice[i%len(colorChoice)]
        c.append(colorsUnified[labels[i]])
    return c


def plotStatStacked(statName, subPlot=None):
    labels, x, ys, allTS, counters, zeroed = getSeriesForStat(statName)
    # Convert bytes to MBs for chart data
    plotted = None
    mbYs = []
    colors  = getColorsForLabel(labels)
    for y in ys:
        mbYs.append(list(map(lambda x : x /HardCodedVals._bytesInKB / HardCodedVals._bytesInKB, y)))
    if subPlot:
        subPlot.stackplot(x,mbYs, labels=labels,picker=True, pickradius=0, colors=colors)
        if (len(sys.argv)>2):
            subPlot.legend(loc='upper right', fontsize=6)
        subPlot.set_title(statName)
    else:
        plotted = plt.stackplot(x,mbYs, labels=labels,picker=True, colors=colors)
        plt.title(statName)
        ax = plt.gca()
        ax.get_xaxis().get_major_formatter().set_scientific(False)
        ax.get_yaxis().get_major_formatter().set_scientific(False)
    return allTS, counters

def getAllMemCombinedSeries(tsSeriesA, tsSeriesB, statMapA, statMapB, zeroed=None):
    countersAnon = statMapA
    countersSwap = statMapB
    ys = []
    labels = []
    fillerAnon = {}
    fillerSwap = {}

    temp = list(tsSeriesA)
    temp2 = list(tsSeriesB)
    allTS = set(temp).union(set(temp2))
    combinedTS = list(allTS)
    combinedTS.sort()

    # Combine them
    combinedCounters = {}
    for counter in countersAnon.keys():
        combinedCounters[counter] = {}
        for ts in combinedTS:
            if counter not in fillerAnon:
                fillerAnon[counter] = 0
                fillerSwap[counter] = 0
            if str(ts) in countersAnon[counter]:
                fillerAnon[counter] = float(countersAnon[counter][str(ts)])
            if counter not in countersSwap:
                fillerSwap[counter] = 0
            else:
                if str(ts) in countersSwap[counter]:
                    fillerSwap[counter] = float(countersSwap[counter][str(ts)])
            valueAnon = fillerAnon[counter]
            valueSwap = fillerSwap[counter]
            combinedCounters[counter][str(ts)] = valueAnon + valueSwap

    # Pad out the data for each time stamp for each process, order the stack graph by biggest process first
    filler = {}
    ordered = list()
    ordered = list(combinedCounters.keys())
    ordered.sort(key= lambda process:max(map(lambda ts : int(combinedCounters[process][ts]),combinedCounters[process].keys())),reverse=True)

    print("Combine anon and swap series")
    with alive_bar(len(ordered)) as bar:
        numZeroed = 0
        for process in ordered:
            bar()
            y = []
            value = 0
            for ts in combinedTS:
                if str(ts) in combinedCounters[process]:
                    filler[process] = combinedCounters[process][str(ts)]
                if process in filler:
                    value = filler[process]
                floatVal = float(value)
                if (floatVal > 0):
                    floatVal = floatVal
                y.append(floatVal/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB)
                combinedCounters[process][str(ts)] = floatVal
            if process in zeroed:
                pos = len(ys)
                numZeroed += 1
            else:
                pos = bisect_left(ys, y, hi=len(ys) - numZeroed, key=lambda y: -1 * y)
            labels.insert(pos, str(process))
            ys.insert(pos, y)

    # Make x axis in seconds not trace time
    x = []
    for ts in combinedTS:
        x.append(float(ts)/HardCodedVals._oneSecondInTraceTime)
    del(filler)
    gc.collect()
    return labels, x, ys, combinedTS, combinedCounters

def getRSSPlusSwapTraceData():
    labelsAnon, x, ysAnon, allTsAnon, countersAnon, zeroedAnon = getSeriesForStat("mem.rss.anon")
    labelsSwap, xSwap, ysSwap, allTsSwap, countersSwap, zeroedSwap = getSeriesForStat("mem.swap")
    zeroedAnon.update(zeroedSwap)
    return getAllMemCombinedSeries(allTsAnon, allTsSwap, countersAnon, countersSwap, zeroedAnon)


# We plot any event marker made by a process called adb_marker, this can be used to insert useful placeholders in the trace e.g. Start of CUJ 1, end of CUJ 1
def plotCustomMarkers():
    qf_endTs = TraceSource._tp.query('select ts from counter order by ts desc limit 1')
    endTS = 0
    for row in qf_endTs:
        endTS=(int(row.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
    q_events = TraceSource._tp.query('select name, ts from slices where track_id in (select id from thread_track where utid in (select utid from thread where upid in (select upid as upid from process where name like "adb_marker"))) order by ts asc')
    labels = list()
    events = list()
    x = list()
    x.append(0)
    for event in q_events:
        ts = (int(event.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
        events.append([event.name, ts])
        labels.append(event.name)
        x.append(((int(event.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime)-0.01)
        x.append(ts)
    x.append(endTS)
    ys = list()
    for event in events:
        y = list()
        for ts in x:
            if ts >= event[1]:
                y.append(1)
            else:
                y.append(0)
        ys.append(y)
    if len(ys)>0:
        fig = plt.figure("Events")
        plt.stackplot(x, ys, labels=labels)
        plt.legend(loc='upper right', bbox_to_anchor=(1.1, 1), fontsize=8)
        return fig
    else:
        return None


def plotGpuUmOneApp(allTS, counters, process):
    x = list(sorted(allTS))
    y = []

    if process not in counters.keys():
        y = [0] * len(allTS)
        return x,y

    for ts in allTS:
        if ts in counters[process]:
            lastVal = float(counters[process][ts])
            y.append(lastVal)
        else:
            y.append(lastVal)
    return x, y


def plotStatOneApp(tsMem, tsFile, tsOOM, counterMem, countersFile, oomCounters, process):
    allTsSet = set(tsMem)
    allTsSet = allTsSet.union(tsFile)
    allTsSet = allTsSet.union(tsOOM)
    xCombined = list(allTsSet)
    xCombined = sorted(xCombined)
    yFile = []
    yRSS = []
    yOOM = []
    labels = ["Anon+Swap", "File"]
    fillerMem = {}
    fillerFile = {}
    fillerOOM = {}

    # combine them
    print("Graph for "+process)

    fillerMem = 0
    fillerFile = 0
    fillerOOM = 1500

    for ts in xCombined:
        if str(ts) in counterMem[process]:
            fillerMem = float(counterMem[process][str(ts)])
        if process in oomCounters and str(ts) in oomCounters[process]:
            fillerOOM = oomCounters[process][str(ts)]
        else:
            fillerOOM = 0
        if str(ts) in countersFile[process]:
            fillerFile = float(countersFile[process][str(ts)])
        yRSS.append(fillerMem/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB)
        yFile.append(fillerFile/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB)
        yOOM.append(fillerOOM)
    return labels, list(map(lambda x : x/1000000000, xCombined)), [yRSS, yFile], yOOM


##### Plot graphics memory based on custom events (emitting application "scrappy_mali" not included)
def plotGfxMemMali():
    qf_endTs = TraceSource._tp.query('select ts from counter order by ts desc limit 1')
    endTS = 0
    for row in qf_endTs:
        endTS=(int(row.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
    q_id_name = TraceSource._tp.query('select id, name from process_counter_track where upid = (select upid as upid from process where name like "%scrappy_mali%") AND name like "%mali%"')
    gfxProcs = list()
    for row in q_id_name:
        gfxProcs.append({"process": (row.name.replace("mali_", "")), "track_id": row.id})
    if (len(gfxProcs) < 1):
        return None, list(), dict()
    counters = {}
    allTS = set()
    for proc in gfxProcs:
        # print(proc["process"])
        # print(proc["track_id"])
        q_name = TraceSource._tp.query("select name from process where pid = "+str(proc["process"]))
        procName = "UNKNOWN"
        for row in q_name:
            procName = row.name
        # print(procName)
        if procName not in counters:
            counters[procName] = {}
        q_counter = TraceSource._tp.query("select ts, value from counter where track_id = "+str(proc["track_id"])+" order by ts asc")
        for row in q_counter:
            ts = (int(row.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
            allTS.add(ts)
            counters[procName][ts] = row.value/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB
        q_endTime = TraceSource._tp.query("select name, end_ts from process where end_ts > 0 and name=\"{}\"".format(procName))
        for endRow in q_endTime:
            if not endRow.name:
                continue
            allTS.add(((int(endRow.end_ts)-baseTs))/HardCodedVals._oneSecondInTraceTime)
            if not endRow.name in counters:
                counters[procName] = {}
            counters[procName][((int(endRow.end_ts)-baseTs))/HardCodedVals._oneSecondInTraceTime] = 0
    allTS.add(endTS)
    x = list(sorted(allTS))
    ys = []
    labelss = []
    for key, proc in counters.items():
        y = []
        # print(key)
        labelss.append(str(key))
        lastVal = 0.0
        for ts in x:
            if ts in proc:
                lastVal = float(proc[ts])
                y.append(lastVal)
            else:
                y.append(lastVal)
                proc[ts] = lastVal
        ys.append(y)
    fig = plt.figure("Graphics")
    # print(x)
    # print(ys)
    # print(labelss)
    plot = plt.stackplot(x,ys, labels=labelss, picker=True, pickradius=0)
    return fig, x, counters


##### Plot graphics memory based on custom events for WebOS
def plotGpuUmMem(type):
    qf_endTs = TraceSource._tp.query('select ts from counter order by ts desc limit 1')
    endTS = 0
    for row in qf_endTs:
        endTS=(int(row.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
    q_id_name = TraceSource._tp.query('select pct.id as id, p.pid as pid, p.name as process from process_counter_track pct inner join process p using(upid) where pct.name = "mem.{}" and process not in ({})'.format(type, skip_process))
    gpuProcs = list()
    for row in q_id_name:
        gpuProcs.append({"process": row.process, "pid": row.pid, "track_id": row.id})
    if (len(gpuProcs) < 1):
        return None, list(), dict()
    # print("Number of process for {}: ".format(type), len(gpuProcs))
    counters = {}
    zeroed = {}
    allTS = set()
    print("Process data for: {}".format(type))
    with alive_bar(len(gpuProcs)) as bar:
        for proc in gpuProcs:
            bar()
            # print(proc["process"])
            # print(proc["track_id"])
            # q_name = TraceSource._tp.query("select name from process where upid = "+str(proc["process"]))
            procName = remove_renderer_id.sub("", str(proc["process"]))
            # for row in q_name:
                # procName = row.name
            # print(procName)
            if procName not in counters:
                counters[procName] = {}
            q_counter = TraceSource._tp.query("select ts, value from counter where track_id = "+str(proc["track_id"])+" order by ts asc")
            for row in q_counter:
                ts = (int(row.ts)-baseTs)/HardCodedVals._oneSecondInTraceTime
                allTS.add(ts)
                counters[procName][ts] = row.value/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB

        q_endTime = TraceSource._tp.query("select name, end_ts from process where end_ts > 0 and name not in ({})".format(skip_process))
        for endRow in q_endTime:
            if not endRow.name:
                continue
            if not endRow.name in counters:
                continue
            allTS.add(((int(endRow.end_ts)-baseTs))/HardCodedVals._oneSecondInTraceTime)
            counters[endRow.name][((int(endRow.end_ts)-baseTs))/HardCodedVals._oneSecondInTraceTime] = 0
            zeroed[endRow.name] = 1
    allTS.add(endTS)
    x = list(sorted(allTS))
    ys = []
    labelss = []
    numZeroed = 0
    print("Add missing data for: {}".format(type))
    with alive_bar(len(counters)) as bar:
        for key, proc in counters.items():
            bar()
            y = []
            # print(key)
            lastVal = 0.0
            for ts in x:
                if ts in proc:
                    lastVal = float(proc[ts])
                    y.append(lastVal)
                    if lastVal == 0:
                        zeroed[key] = 1
                else:
                    y.append(lastVal)
                    proc[ts] = lastVal
            if key in zeroed:
                pos = len(ys)
                numZeroed += 1
            else:
                pos = bisect_left(ys, y, hi=len(ys) - numZeroed, key=lambda y: -1 * y)
            ys.insert(pos, y)
            labelss.insert(pos, str(key))
    fig = plt.figure("Graphics for {}".format(type))
    # print(x)
    # print(ys)
    # print(labelss)
    plot = plt.stackplot(x,ys, labels=labelss, picker=True, pickradius=0)
    del q_id_name, q_counter, q_endTime
    gc.collect()
    return fig, x, counters


# Picker globals
pickedStrings = []
processedPickedStrings = []
processedX = 0
figTextArtist = None

def pickEvent(event):
    if hasattr(event, "artist"):
        if (event.artist.get_label() in memCounters.keys()):
            pickedStrings.append(event.artist.get_label())
        else:
            print("Can't find label in memCounters: ", event.artist.get_label())

def buttonPress(event):
    global processedPickedStrings
    global processedX
    print("")
    global figTextArtist
    header = "Total | Anon+Swap | File | OOM  | Process\n"
    if gfxFig is not None:
        header = "Total | Anon+Swap | File | Graphics | OOM  | Process\n"
    elif gpuFig is not None:
        header = "Total | Anon+Swap | File | GPU | UM | OOM  | Process\n"
    figureText = ""
    closestTS=0
    arrayPosClosest = bisect_left(memTS, event.xdata*HardCodedVals._oneSecondInTraceTime)
    if (arrayPosClosest > 0):
        try:
            closestTS = memTS[arrayPosClosest]
        except IndexError:
            closestTS = memTS[-1]
    try:
        memClosestEvent = memTS[bisect_left(memTS, event.xdata*HardCodedVals._oneSecondInTraceTime)]
    except IndexError:
        memClosestEvent = memTS[-1]
    try:
        fileClosestEvent = fileTS[bisect_left(fileTS, event.xdata*HardCodedVals._oneSecondInTraceTime)]
    except IndexError:
        fileClosestEvent = fileTS[-1]
    gfxClosestEvent = 0
    if len(gfxX)>0:
        try:
            gfxClosestEvent = gfxX[bisect_left(gfxX, event.xdata)]
        except IndexError:
            gfxClosestEvent = gfxX[-1]
    gpuClosestEvent = 0
    if len(gpuX)>0:
        try:
            gpuClosestEvent = gpuX[bisect_left(gpuX, event.xdata)]
        except IndexError:
            gpuClosestEvent = gpuX[-1]
    umClosestEvent = 0
    if len(umX)>0:
        try:
            umClosestEvent = umX[bisect_left(umX, event.xdata)]
        except IndexError:
            umClosestEvent = umX[-1]
    try:
        oomClosestEvent = oomTS[bisect_left(oomTS, event.xdata*HardCodedVals._oneSecondInTraceTime)]
    except IndexError:
        oomClosestEvent = oomTS[-1]

    processedPickedStrings = []
    for process in pickedStrings:
        processedPickedStrings.append(process)
        processStats = ""
        if process not in memCounters:
            continue

        memVal = memCounters[process][str(memClosestEvent)]
        processStats = processStats + str(round(memCounters[process][str(memClosestEvent)]/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"MB  "
        fileVal = fileCounters[process][str(fileClosestEvent)]
        processStats = processStats + str(round(fileCounters[process][str(fileClosestEvent)]/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"MB  "

        if gfxFig is not None:
            if process in gfxCounters:
                gfxVal = gfxCounters[process][gfxClosestEvent]
                processStats = processStats + str(round(gfxVal,2))+"MB  "
            else:
                processStats = processStats + "0 MB  "
        elif gpuFig is not None:
            if process in gpuCounters:
                gpuVal = gpuCounters[process][gpuClosestEvent]
                processStats = processStats + str(round(gpuVal,2))+"MB  "
            else:
                processStats = processStats + "0 MB  "
            if process in umCounters:
                umVal = umCounters[process][umClosestEvent]
                processStats = processStats + str(round(umVal,2))+"MB  "
            else:
                processStats = processStats + "0 MB  "
        else:
            # Process doesn't use any gfx memory
            processStats = processStats + str(round(0,2))+"MB  "

        try:
            processStats = processStats + str(round(oomCounters[process][str(oomClosestEvent)]))+"  "
        except KeyError:
            processStats = processStats + str(0)+"  "

        processStats = str(round((fileVal+memVal)/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"MB  "+ processStats
        processStats = processStats + " " + process
        figureText = figureText + "\n" +processStats
    processedX = event.xdata
    if len(pickedStrings) == 1:
        if event.button == 3:
            plt.figure(pickedStrings[0])
        else:
            plt.figure("Picked App View")
            plt.clf()

        plotSingleProcessMemChart(memTS, fileTS, oomTS, gpuX, umX, memCounters, fileCounters, oomCounters, gpuCounters, umCounters, pickedStrings[0])
        plt.draw()
        pass
    else:
        pass

    printAll = True
    collectedValues = {}
    if printAll:
        print("At "+str(event.xdata)+":\n"+"Total (MB)\tAnon+Swap (MB)\tFile (MB)\tGfx (MB)\tGPU (MB)\tUM (MB)\tOOM"+"\n")
        for process in memCounters.keys():
            collectedValues[process] = {}
            if (process in oomCounters):
                collectedValues[process]["oom"] = oomCounters[process][str(oomClosestEvent)]
            else:
                # Not sure what to do with missing OOM set to -2000 for now
                collectedValues[process]["oom"] = -2000
            if not process in fileCounters:
                print("Key: ", process," not in fileCounters")
                collectedValues[process]["rssFile"] = 0
            else:
                collectedValues[process]["rssFile"] = fileCounters[process][str(fileClosestEvent)]
            collectedValues[process]["rssAnon"] = memCounters[process][str(memClosestEvent)]
            collectedValues[process]["total"] = collectedValues[process]["rssFile"] + collectedValues[process]["rssAnon"]
            if (process in gfxCounters):
                collectedValues[process]["gfx"] = gfxCounters[process][gfxClosestEvent]
            else:
                collectedValues[process]["gfx"] = 0
            if (process in gpuCounters):
                collectedValues[process]["gpu"] = gpuCounters[process][gpuClosestEvent]
            else:
                collectedValues[process]["gpu"] = 0
            if (process in umCounters):
                collectedValues[process]["um"] = umCounters[process][umClosestEvent]
            else:
                collectedValues[process]["um"] = 0
        sorter = list(collectedValues.keys())
        sorter.sort(key= lambda process : collectedValues[process]["total"],reverse=False)
        for process in sorter:
            print(str(round(collectedValues[process]["total"]/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"\t"+str(round(collectedValues[process]["rssAnon"]/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"\t"+str(round(collectedValues[process]["rssFile"]/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))+"\t"+str(round(collectedValues[process]["gfx"],2))+"\t"+str(round(collectedValues[process]["gpu"],2))+"\t"+str(round(collectedValues[process]["um"],2))+"\t"+str(round(collectedValues[process]["oom"]))+"\t"+process[:60])
        print(""+str(
            round(
                sum(
                    map(lambda process : collectedValues[process]["total"], collectedValues.keys()))/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))
                    +"\t"+str(
            round(
                sum(
                    map(lambda process : collectedValues[process]["rssAnon"], collectedValues.keys()))/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))
                  +"\t"+str(
            round(
                sum(
                    map(lambda process : collectedValues[process]["rssFile"], collectedValues.keys()))/HardCodedVals._bytesInKB/HardCodedVals._bytesInKB,2))
                    +"\t"+"TOTAL"
                    )
    plt.figure("Data Picker")
    plt.axis('off')
    plt.clf()
    plt.axis('off')
    figureText = figureText + "\n"
    if figTextArtist is not None:
        figTextArtist.remove()
    figTextArtist = plt.text(-0.1, 1.1,header+figureText,
     horizontalalignment='left',
     verticalalignment='top',)
    print("The picked event is :", pickedStrings)
    pickedStrings.clear()
    plt.draw()
    if event.button == 3:
        plt.show()

plt.figure("Picked App View")
plt.figure("Data Picker")
plt.axis('off')

eventFig = plotCustomMarkers()

# Draw graphics memory on a stack plot
gfxFig, gfxX, gfxCounters = plotGfxMemMali()

# Draw graphics memory for WebOS on a stack plot
gpuFig, gpuX, gpuCounters = plotGpuUmMem("gpu")
umFig, umX, umCounters = plotGpuUmMem("um")

memReclaimX, memReclaimYs, memReclaimFig = getMemReclaimSeries()


# three graphs
fig, axs = plt.subplots(3, num='Device Wide View', sharex=True)


plt.title('File, RSS+Swap and OOM')
memTS, memCounters = plotMemRssAnonAndSwap(axs[1])
oomTS, oomCounters = plotOOMTransitionLineGraph(axs[2])
fileTS, fileCounters = plotStatStacked("mem.rss.file", axs[0])
print("file: ", len(fileTS), "/", len(fileCounters))
print("mem: ", len(memTS), "/", len(memCounters))
print("oom: ", len(oomTS), "/", len(oomCounters))


fileAx = axs[0]
memRssAx = axs[1]
oomAx = axs[2]
fileAx.set_ylabel('MB')


memRssAx.set_ylabel('MB')

oomAx.set_ylabel('OOM')
oomAx.set_xlabel("Time (s)")

if (len(sys.argv)>2):
    plt.figure("Total Mem")
    plotTotalMemSelectedProcess(memTS, fileTS, memCounters, fileCounters, memTS)

fig.canvas.mpl_connect("button_press_event",buttonPress)
fig.canvas.mpl_connect("pick_event", pickEvent)
if gfxFig is not None:
    gfxFig.canvas.mpl_connect("button_press_event",buttonPress)
    gfxFig.canvas.mpl_connect("pick_event", pickEvent)

if gpuFig is not None:
    gpuFig.canvas.mpl_connect("button_press_event",buttonPress)
    gpuFig.canvas.mpl_connect("pick_event", pickEvent)

if umFig is not None:
    umFig.canvas.mpl_connect("button_press_event",buttonPress)
    umFig.canvas.mpl_connect("pick_event", pickEvent)

if memReclaimFig is not None:
    memReclaimFig.canvas.mpl_connect("button_press_event",buttonPress)
    memReclaimFig.canvas.mpl_connect("pick_event", pickEvent)

if eventFig is not None:
    eventFig.canvas.mpl_connect("button_press_event",buttonPress)
    eventFig.canvas.mpl_connect("pick_event", pickEvent)



print("\n\nFinished processing\n")
plt.show()
