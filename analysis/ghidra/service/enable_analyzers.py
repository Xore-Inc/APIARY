#@category Analysis
#@runtime Jython

# Pre-script (#4631): switch on analyzers that Ghidra leaves off by default for
# some programs. It only sets options; the analysis itself runs afterwards.
#
# Decompiler Parameter ID recovers parameters and return types with the
# decompiler. Ghidra enables it only for small Windows programs.
ENABLE = ["Decompiler Parameter ID"]

known = getCurrentAnalysisOptionsAndValues(currentProgram)
for name in ENABLE:
    if known.containsKey(name):
        setAnalysisOption(currentProgram, name, "true")
