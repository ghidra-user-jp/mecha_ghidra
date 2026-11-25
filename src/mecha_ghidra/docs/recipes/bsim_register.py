"""Add this program's function signatures to the BSim database
Requires: bsim, write
Keywords: BSim register, ingest, insert executable, generate signatures, populate BSim database.
Raw Ghidra BSim API (db.bsim has no write methods).  Analyse the program first: only functions get signatures.
"""

from ghidra.features.bsim.query import BSimClientFactory, GenSignatures
from ghidra.features.bsim.query.protocol import InsertRequest, QueryExeInfo
from ghidra.framework.protocol.ghidra import GhidraURL

status = db.bsim.status()  # also puts the server's credentials in place for the raw client below
if not status["reachable"]:
    raise RuntimeError(status["error"])
database = BSimClientFactory.buildClient(BSimClientFactory.deriveBSimURL(db.bsim.url), False)
signatures = None
try:
    if not database.initialize():
        raise RuntimeError(database.getLastError().message)
    known = QueryExeInfo()
    known.filterMd5 = program.getExecutableMD5()
    if known.execute(database).recordCount > 0:
        result = {"registered": False, "reason": "this executable is already in the database"}
    else:
        info = database.getInfo()
        signatures = GenSignatures(info.trackcallgraph)
        signatures.setVectorFactory(database.getLSHVectorFactory())
        signatures.addExecutableCategories(info.execats)
        signatures.addFunctionTags(info.functionTags)
        signatures.addDateColumnName(info.dateColumnName)
        # Where the program lives, so a match can be opened later: project URL and folder.
        domain_file = program.getDomainFile()
        file_url = domain_file.getSharedProjectURL(None) or domain_file.getLocalProjectURL(None)
        folder = str(GhidraURL.getProjectPathname(file_url)).rsplit("/", 1)[0] or "/"
        signatures.openProgram(program, None, None, None, GhidraURL.getProjectURL(file_url).toExternalForm(), folder)
        functions = program.getFunctionManager()
        signatures.scanFunctions(functions.getFunctions(True), functions.getFunctionCount(), monitor)
        manager = signatures.getDescriptionManager()
        for description in manager.listAllFunctions():
            description.sortCallgraph()  # removes duplicate callees, which the insert rejects
        request = InsertRequest()
        request.manage = manager
        response = request.execute(database)
        if response is None:
            raise RuntimeError(database.getLastError().message)
        result = {"registered": True, "functions": int(response.numfunc), "executables": int(response.numexe)}
finally:
    if signatures is not None:
        signatures.dispose()
    database.close()
result
