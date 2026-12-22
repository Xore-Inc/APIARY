// Builds one Function ID database from the programs of the project it runs in.
// Top-level folders are "<family>@<version>@<variant>"; every program below one
// becomes part of that library. Arguments: output .fidbf, language id.
import java.io.File;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.feature.fid.db.*;
import ghidra.feature.fid.service.*;
import ghidra.framework.model.*;
import ghidra.program.database.ProgramContentHandler;

public class BuildLibraryFid extends GhidraScript {

	private void programs(DomainFolder folder, List<DomainFile> found) {
		for (DomainFile file : folder.getFiles()) {
			if (ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(file.getContentType())) {
				found.add(file);
			}
		}
		for (DomainFolder sub : folder.getFolders()) {
			programs(sub, found);
		}
	}

	@Override
	protected void run() throws Exception {
		File out = new File(getScriptArgs()[0]);
		String language = getScriptArgs()[1];
		File work = File.createTempFile("build", ".fidb");
		work.delete();
		FidFileManager manager = FidFileManager.getInstance();
		manager.createNewFidDatabase(work);
		FidFile file = manager.addUserFidFile(work);
		FidService service = new FidService();
		try (FidDB db = file.getFidDB(true)) {
			for (DomainFolder folder : getProjectRootFolder().getFolders()) {
				String[] id = folder.getName().split("@");
				if (id.length != 3) {
					continue;
				}
				List<DomainFile> found = new ArrayList<>();
				programs(folder, found);
				FidPopulateResult result = service.createNewLibraryFromPrograms(db, id[0], id[1], id[2],
					found, null, new FidFilter(language, "", ""), null, null, monitor);
				println("LIBRARY " + folder.getName() + " programs=" + found.size() + " visited=" +
					result.getTotalAttempted() + " added=" + result.getTotalAdded() + " " + result.getFailures());
			}
			db.saveDatabase("built", monitor);
		}
		// Reopened for reading: a database open for update cannot be written out.
		try (FidDB db = file.getFidDB(false)) {
			db.saveRawDatabaseFile(out, monitor);
		}
	}
}
