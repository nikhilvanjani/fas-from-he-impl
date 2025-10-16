import sys
import trace

# create a Trace object, telling it what to ignore, and whether to
# do tracing or line-counting or both.
tracer = trace.Trace(
    # ignoredirs=[sys.prefix, sys.exec_prefix],
    trace=1,
    count=1,
    # countfuncs = 1,
    countcallers = 1)

def add(a, b):
    return a + b

def add2(a, b):
    return a + b

def main2():
    a = 2
    b = 3
    res = add2(a, b)
    print('a = {}, b = {}, res = {}'.format(a, b, res))

def main():
    a = 2
    b = 3
    res = add(a, b)
    print('a = {}, b = {}, res = {}'.format(a, b, res))
    main2()

# run the new command using the given tracer
tracer.runfunc(main)

# make a report, placing output in the current directory
r = tracer.results()
r.write_results(show_missing=True, coverdir=".")

