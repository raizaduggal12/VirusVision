import warnings
warnings.filterwarnings("ignore")

import os
import sys
import math
import array

import pefile
import joblib


# ------------------ Helper Functions ------------------ #

def get_entropy(data):
    """Calculate Shannon entropy of given byte sequence."""
    if len(data) == 0:
        return 0.0

    occurrences = array.array('L', [0] * 256)
    for x in data:
        # x may be int (Python 3) or byte/char
        idx = x if isinstance(x, int) else ord(x)
        occurrences[idx] += 1

    entropy = 0.0
    length = float(len(data))
    for count in occurrences:
        if count:
            p_x = count / length
            entropy -= p_x * math.log(p_x, 2)

    return entropy


def get_resources(pe):
    """Extract entropy and size of resources from PE."""
    resources = []
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        try:
            for resource_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                if hasattr(resource_type, "directory"):
                    for resource_id in resource_type.directory.entries:
                        if hasattr(resource_id, "directory"):
                            for resource_lang in resource_id.directory.entries:
                                data = pe.get_data(
                                    resource_lang.data.struct.OffsetToData,
                                    resource_lang.data.struct.Size,
                                )
                                size = resource_lang.data.struct.Size
                                entropy = get_entropy(data)
                                resources.append([entropy, size])
        except Exception:
            # If anything goes wrong, just return what we have so far
            return resources
    return resources


def get_version_info(pe):
    """Extract version info dictionary from PE (robust for Python 3)."""
    res = {}

    if hasattr(pe, "FileInfo"):
        for fileinfo in pe.FileInfo:
            key = fileinfo.Key
            if isinstance(key, bytes):
                key = key.decode(errors="ignore")

            if key == "StringFileInfo":
                for st in fileinfo.StringTable:
                    for k, v in st.entries.items():
                        if isinstance(k, bytes):
                            k = k.decode(errors="ignore")
                        if isinstance(v, bytes):
                            v = v.decode(errors="ignore")
                        res[k] = v

            elif key == "VarFileInfo":
                for var in fileinfo.Var:
                    # var.entry is a dict-like object
                    for k, v in var.entry.items():
                        if isinstance(k, bytes):
                            k = k.decode(errors="ignore")
                        res[k] = v

    if hasattr(pe, "VS_FIXEDFILEINFO"):
        res["flags"] = pe.VS_FIXEDFILEINFO.FileFlags
        res["os"] = pe.VS_FIXEDFILEINFO.FileOS
        res["type"] = pe.VS_FIXEDFILEINFO.FileType
        res["file_version"] = pe.VS_FIXEDFILEINFO.FileVersionLS
        res["product_version"] = pe.VS_FIXEDFILEINFO.ProductVersionLS
        res["signature"] = pe.VS_FIXEDFILEINFO.Signature
        res["struct_version"] = pe.VS_FIXEDFILEINFO.StrucVersion

    return res


def extract_infos(fpath):
    """Extract all numeric features used by the classifier from a PE file."""
    res = {}
    pe = pefile.PE(fpath)

    # --------- File header / optional header fields --------- #
    res["Machine"] = pe.FILE_HEADER.Machine
    res["SizeOfOptionalHeader"] = pe.FILE_HEADER.SizeOfOptionalHeader
    res["Characteristics"] = pe.FILE_HEADER.Characteristics
    res["MajorLinkerVersion"] = pe.OPTIONAL_HEADER.MajorLinkerVersion
    res["MinorLinkerVersion"] = pe.OPTIONAL_HEADER.MinorLinkerVersion
    res["SizeOfCode"] = pe.OPTIONAL_HEADER.SizeOfCode
    res["SizeOfInitializedData"] = pe.OPTIONAL_HEADER.SizeOfInitializedData
    res["SizeOfUninitializedData"] = pe.OPTIONAL_HEADER.SizeOfUninitializedData
    res["AddressOfEntryPoint"] = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    res["BaseOfCode"] = pe.OPTIONAL_HEADER.BaseOfCode

    try:
        res["BaseOfData"] = pe.OPTIONAL_HEADER.BaseOfData
    except AttributeError:
        res["BaseOfData"] = 0

    res["ImageBase"] = pe.OPTIONAL_HEADER.ImageBase
    res["SectionAlignment"] = pe.OPTIONAL_HEADER.SectionAlignment
    res["FileAlignment"] = pe.OPTIONAL_HEADER.FileAlignment
    res["MajorOperatingSystemVersion"] = pe.OPTIONAL_HEADER.MajorOperatingSystemVersion
    res["MinorOperatingSystemVersion"] = pe.OPTIONAL_HEADER.MinorOperatingSystemVersion
    res["MajorImageVersion"] = pe.OPTIONAL_HEADER.MajorImageVersion
    res["MinorImageVersion"] = pe.OPTIONAL_HEADER.MinorImageVersion
    res["MajorSubsystemVersion"] = pe.OPTIONAL_HEADER.MajorSubsystemVersion
    res["MinorSubsystemVersion"] = pe.OPTIONAL_HEADER.MinorSubsystemVersion
    res["SizeOfImage"] = pe.OPTIONAL_HEADER.SizeOfImage
    res["SizeOfHeaders"] = pe.OPTIONAL_HEADER.SizeOfHeaders
    res["CheckSum"] = pe.OPTIONAL_HEADER.CheckSum
    res["Subsystem"] = pe.OPTIONAL_HEADER.Subsystem
    res["DllCharacteristics"] = pe.OPTIONAL_HEADER.DllCharacteristics
    res["SizeOfStackReserve"] = pe.OPTIONAL_HEADER.SizeOfStackReserve
    res["SizeOfStackCommit"] = pe.OPTIONAL_HEADER.SizeOfStackCommit
    res["SizeOfHeapReserve"] = pe.OPTIONAL_HEADER.SizeOfHeapReserve
    res["SizeOfHeapCommit"] = pe.OPTIONAL_HEADER.SizeOfHeapCommit
    res["LoaderFlags"] = pe.OPTIONAL_HEADER.LoaderFlags
    res["NumberOfRvaAndSizes"] = pe.OPTIONAL_HEADER.NumberOfRvaAndSizes

    # ---------------- Sections statistics ---------------- #
    res["SectionsNb"] = len(pe.sections)

    entropy = [s.get_entropy() for s in pe.sections]
    res["SectionsMeanEntropy"] = sum(entropy) / len(entropy) if entropy else 0
    res["SectionsMinEntropy"] = min(entropy) if entropy else 0
    res["SectionsMaxEntropy"] = max(entropy) if entropy else 0

    raw_sizes = [s.SizeOfRawData for s in pe.sections]
    res["SectionsMeanRawsize"] = sum(raw_sizes) / len(raw_sizes) if raw_sizes else 0
    res["SectionsMinRawsize"] = min(raw_sizes) if raw_sizes else 0
    res["SectionsMaxRawsize"] = max(raw_sizes) if raw_sizes else 0

    virtual_sizes = [s.Misc_VirtualSize for s in pe.sections]
    res["SectionsMeanVirtualsize"] = (
        sum(virtual_sizes) / len(virtual_sizes) if virtual_sizes else 0
    )
    res["SectionsMinVirtualsize"] = min(virtual_sizes) if virtual_sizes else 0
    res["SectionsMaxVirtualsize"] = max(virtual_sizes) if virtual_sizes else 0

    # ---------------- Imports / Exports ---------------- #
    try:
        res["ImportsNbDLL"] = len(pe.DIRECTORY_ENTRY_IMPORT)
        imports = sum([x.imports for x in pe.DIRECTORY_ENTRY_IMPORT], [])
        res["ImportsNb"] = len(imports)
        res["ImportsNbOrdinal"] = 0  # kept same as in training
    except AttributeError:
        res["ImportsNbDLL"] = 0
        res["ImportsNb"] = 0
        res["ImportsNbOrdinal"] = 0

    try:
        res["ExportNb"] = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
    except AttributeError:
        res["ExportNb"] = 0

    # ---------------- Resources ---------------- #
    resources = get_resources(pe)
    res["ResourcesNb"] = len(resources)

    if resources:
        entropy_vals = [r[0] for r in resources]
        size_vals = [r[1] for r in resources]

        res["ResourcesMeanEntropy"] = sum(entropy_vals) / len(entropy_vals)
        res["ResourcesMinEntropy"] = min(entropy_vals)
        res["ResourcesMaxEntropy"] = max(entropy_vals)

        res["ResourcesMeanSize"] = sum(size_vals) / len(size_vals)
        res["ResourcesMinSize"] = min(size_vals)
        res["ResourcesMaxSize"] = max(size_vals)
    else:
        res["ResourcesMeanEntropy"] = 0
        res["ResourcesMinEntropy"] = 0
        res["ResourcesMaxEntropy"] = 0
        res["ResourcesMeanSize"] = 0
        res["ResourcesMinSize"] = 0
        res["ResourcesMaxSize"] = 0

    # ---------------- Load config ---------------- #
    try:
        res["LoadConfigurationSize"] = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct.Size
    except AttributeError:
        res["LoadConfigurationSize"] = 0

    # ---------------- Version info ---------------- #
    try:
        version_infos = get_version_info(pe)
        res["VersionInformationSize"] = len(version_infos.keys())
    except Exception:
        res["VersionInformationSize"] = 0

    return res


# ------------------ Model Loading ------------------ #

def _get_paths():
    """
    Get absolute paths to classifier.pkl and features.pkl,
    independent of current working directory (important for Flask / Render).
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    clf_path = os.path.join(base_dir, "Extract", "Classifier", "classifier.pkl")
    features_path = os.path.join(base_dir, "Extract", "Classifier", "features.pkl")
    return clf_path, features_path



def load_model_and_features():
    """Load the trained classifier and the list of feature names."""
    clf_path, features_path = _get_paths()

    clf = joblib.load(clf_path)
    features = joblib.load(features_path)

    # Ensure feature names are a list-like structure
    if isinstance(features, dict):
        features = list(features)

    return clf, list(features)


# ------------------ Flask Prediction Function ------------------ #

def predict_pe_from_flask(file_path: str) -> str:
    """
    Given the path of an uploaded PE file, extract features,
    apply the trained classifier, and return a human-readable message.
    """
    try:
        # Load classifier and feature list
        try:
            clf, feature_names = load_model_and_features()
        except Exception as e:
            # Most common cause: sklearn / numpy version mismatch with old pickle
            return f"❌ Error loading classifier or features: {e}"

        # Extract features from the PE file
        try:
            data = extract_infos(file_path)
        except Exception as e:
            return f"❌ Error extracting PE features: {e}"

        # Build feature vector in the exact order used during training
        pe_features = []
        missing = []
        for f in feature_names:
            if f in data:
                pe_features.append(data[f])
            else:
                # If a feature is missing, use 0 and remember for debugging
                pe_features.append(0)
                missing.append(f)

        if missing:
            print(f"⚠️ Missing features in PE file, filled with 0: {missing}")

        # Do prediction
        try:
            res = clf.predict([pe_features])[0]
        except Exception as e:
            return f"❌ Error during model prediction: {e}"

        label = ["malicious", "legitimate"][res]

        return f"✅ The file '{os.path.basename(file_path)}' is {label.upper()}."

    except Exception as e:
        # Catch-all for any unexpected error
        return f"❌ Unexpected error during prediction: {e}"


# ------------------ CLI entry point ------------------ #

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("⚠️ Please provide a PE file path to scan.")
        print("Example: python Extract/PE_main.py C:\\Windows\\System32\\notepad.exe")
    else:
        file_path = sys.argv[1]
        result = predict_pe_from_flask(file_path)
        print(result)
