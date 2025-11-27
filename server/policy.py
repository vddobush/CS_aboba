import json
import csv
from typing import Tuple, Union
from datetime import datetime

def load_RBAC_helper(user_roles_path, role_perms_path):
    opened_json = None
    opened_csv = None
    stored_csv = []
    paths = []
    RBAC_policy = {}
    with open(user_roles_path,"r") as json_file, open(role_perms_path,"r") as csv_file:
        opened_json = json.load(json_file)
        opened_csv = csv.reader(csv_file, delimiter=',')
        for row in opened_csv:
            stored_csv.append(row)
            paths.append(row[1])
        for item in opened_json.items():
            if item[0] not in RBAC_policy:
                RBAC_policy[item[0]] = {}
            for role in item[1]:
                for row in stored_csv:
                    if row[0] == role:
                        resource = row[1]
                        perms = row[2:]
                        if role not in RBAC_policy[item[0]]:
                            RBAC_policy[item[0]][role] = {}
                        RBAC_policy[item[0]][role][resource] = perms
    print("Loaded RBAC file")
    return RBAC_policy, paths
"""
THIS IS TERRIBLE PLEASE LET ME KNOW IF YOU FIGURE OUT A BETTER WAY
"""
def RBAC_path_helper(file_path, paths):
    """Find the longest prefix match for file_path in available paths"""
    # Normalize the file path
    file_path = file_path.strip('/')
    file_parts = file_path.split('/') if file_path else []
    
    best_match = '/'
    best_match_length = 0
    
    for path in paths:
        path = path.strip('/')
        path_parts = path.split('/') if path else []
        
        # Check if this path is a prefix of file_path
        if len(path_parts) > len(file_parts):
            continue
        
        # For root path
        if path == '' or path == '/':
            if best_match_length == 0:
                best_match = '/'
            continue
            
        is_prefix = all(
            file_parts[i] == path_parts[i]
            for i in range(len(path_parts))
        )
        
        if is_prefix and len(path_parts) > best_match_length:
            best_match = '/' + '/'.join(path_parts)
            best_match_length = len(path_parts)
    
    return best_match

RBAC_policy, paths = load_RBAC_helper("server/data/user_roles.json","server/data/role_perms.csv")
"""  
NEED TO IMPLEMENT ALLOWED AND DENIED PERMISSION OVERRIDES
"""
def RBAC(user, file_path, action,allow_dict=None,deny_dict=None):
    matched_path = RBAC_path_helper(file_path,paths)

    # Check deny_dict with parent paths
    if deny_dict is not None:
        user_deny = deny_dict.get(user,None)
        if user_deny is not None:
            file_path_deny = user_deny.get(matched_path,None)
            if file_path_deny is not None and action in file_path_deny:
                return False
    
    # Check allow_dict with parent paths
    if allow_dict is not None:
        user_allow = allow_dict.get(user,None)
        if user_allow is not None:
            file_path_allow = user_allow.get(matched_path,None)
            if file_path_allow is not None and action in file_path_allow:
                return True
    
    user_roles = RBAC_policy.get(user,None)
    if user_roles is None:
        return False
    
    for role in user_roles.keys():
        role_resources = user_roles.get(role,None)
        if role_resources is not None:
            resource_perms = role_resources.get(matched_path,None)
            if resource_perms is not None:
                resource_perms_dict = {
                "read" : resource_perms[0],
                "write" : resource_perms[1],
                "delete" : resource_perms[2],
                "execute": resource_perms[3]
            }
                if resource_perms_dict.get(action,"N") == "Y":
                    return True
    return False

def load_MAC_helper(mac_labels_path):
    with open(mac_labels_path) as json_file:
        json_opened = json.load(json_file)
        print("Loaded MAC file")
        return json_opened

MAC_policy = load_MAC_helper("server/data/mac_labels.json")
"""
THIS IS TERRIBLE PLEASE LET ME KNOW IF YOU FIGURE OUT A BETTER WAY
"""
def MAC_path_helper(file_path, MAC_file_policy):
    """Find the longest prefix match for file_path in MAC policy paths"""
    # Normalize the file path
    file_path = file_path.strip('/')
    file_parts = file_path.split('/') if file_path else []
    
    best_match = '/'
    best_match_length = 0
    
    for path in MAC_file_policy.keys():
        path = path.strip('/')
        path_parts = path.split('/') if path else []
        
        # Check if this path is a prefix of file_path
        if len(path_parts) > len(file_parts):
            continue
        
        # For root path
        if path == '' or path == '/':
            if best_match_length == 0:
                best_match = '/'
            continue
            
        is_prefix = all(
            file_parts[i] == path_parts[i]
            for i in range(len(path_parts))
        )
        
        if is_prefix and len(path_parts) > best_match_length:
            best_match = '/' + '/'.join(path_parts)
            best_match_length = len(path_parts)
    
    return best_match
"""
MAC AT THE MOMENT ALLOWS PEOPLE TO ACCESS FILES IF NOT OTHERWISE SPECIFIED
IF MAC DEFAULT LABEL AND CLEARANCE CHANGES UPDATE THIS!!!!
"""
def MAC(user, file_path):
    MAC_user_policy = MAC_policy["user_clearances"]
    MAC_file_policy = MAC_policy["path_labels"]
    file_path = MAC_path_helper(file_path,MAC_file_policy)
    MAC_clearance_policy = MAC_policy["security_levels"]
    user_clearance = MAC_clearance_policy.get(MAC_user_policy.get(user,None),None)
    file_clearance = MAC_clearance_policy.get(MAC_file_policy.get(file_path,None),0)
    if user_clearance is None:
        return False
    if user_clearance >= file_clearance:
        return True
    return False

def load_DAC_helper(dac_owners_path):
    csv_stored=[]
    with open(dac_owners_path,"r") as csv_file:
        csv_opened = csv.reader(csv_file,delimiter=",")
        for row in csv_opened:
            csv_stored.append(row)
    print("Loaded DAC file")
    return csv_stored
"""
THIS IS TERRIBLE PLEASE LET ME KNOW IF YOU FIGURE OUT A BETTER WAY
"""
def DAC_path_helper(file_path, DAC_policy):
    """Find the longest prefix match for file_path in DAC policy paths"""
    # Normalize the file path
    file_path = file_path.strip('/')
    file_parts = file_path.split('/') if file_path else []
    
    best_match = '/'
    best_match_length = 0
    
    for entry in DAC_policy:
        path = entry[0].strip('/')
        path_parts = path.split('/') if path else []
        
        # Check if this path is a prefix of file_path
        if len(path_parts) > len(file_parts):
            continue
        
        # For root path
        if path == '' or path == '/':
            if best_match_length == 0:
                best_match = '/'
            continue
            
        is_prefix = all(
            file_parts[i] == path_parts[i]
            for i in range(len(path_parts))
        )
        
        if is_prefix and len(path_parts) > best_match_length:
            best_match = '/' + '/'.join(path_parts)
            best_match_length = len(path_parts)
    
    return best_match


DAC_policy = load_DAC_helper("server/data/dac_owners.csv")
with open("server/data/user_roles.json","r") as json_file:
        json_opened = json.load(json_file)
print("Loaded user roles")
"""
VERY UGLY SOLUTION MAYBE MAKE IT MORE NICE
"""
def DAC(user,file_path,action):
    user_roles = json_opened.get(user,None)
    mode_dict = {7:["r","w","x"],
                 6:["r","w"],
                 5:["r","x"],
                 4:["r"],
                 3:["w","x"],
                 2:["w"],
                 1:["x"],
                 0:[]}
    file_path = DAC_path_helper(file_path,DAC_policy)
    for entry in DAC_policy:
        if entry[0] == file_path:
            owner = entry[1]
            group = entry[2]
            mode = list(str(entry[3]))
            # Check if user is owner
            if user == owner:
                if action in mode_dict[int(mode[0])]:
                    return True
            # Check if user is in group
            if user == group:
                if action in mode_dict[int(mode[1])]:
                    return True
            # Check if user has a role that matches owner or group
            if user_roles is not None:
                for role in user_roles:
                    if role == owner:
                        if action in mode_dict[int(mode[0])]:
                            return True
                    if role == group:
                        if action in mode_dict[int(mode[1])]:
                            return True
            # Fall through to 'others' permissions
            if action in mode_dict[int(mode[2])]:
                return True
    return False
def composite_rule(user,file_path,action, justify=False) -> Union[bool, Tuple[bool, bool, bool, bool]]:
    DAC_dict = {
        "read" : "r",
        "write" : "w",
        "delete" : "w",
        "execute" : "x",
    }
    
    rbac_accept = RBAC(user,file_path,action) 
    mac_accept = MAC(user,file_path)
    dac_accept = DAC(user,file_path,DAC_dict[action])

    if rbac_accept and mac_accept and dac_accept:
        if not justify:
            return True
        else:
            return True, True, True, True
    
    if not justify:
        return False
    else:
        return False, rbac_accept, mac_accept, dac_accept

AUDIT_PATH = "server/audit.jsonl"
def authorize(user:str, op:str, path:str) -> bool:
    accepted, rbac, mac, dac = composite_rule(user, path, op, True)
    
    justification_string = (
        f"RBAC:{'passed' if rbac else 'denied'} - "
        f"MAC:{'passed' if mac else 'denied'} - "
        f"DAC:{'passed' if dac else 'denied'}"
    )

    audit_dict = {
        "user": user,
        "op": op,
        "path": path,
        "allowed": accepted,
        "reason": justification_string,
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    jsonification = json.dumps(audit_dict)
    with open(AUDIT_PATH, "a") as audit_file:
        audit_file.write(jsonification)
        audit_file.write("\n")
    return accepted
