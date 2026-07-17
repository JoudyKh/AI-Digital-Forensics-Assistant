# CERT r6.2 Dataset Report

Generated: 2026-07-17 11:29:43.298174

---

# LDAP

Total Files: 18

### 2009-12.csv

- Sample Shape: (100, 10)


#### Columns

- employee_name (object)
- user_id (object)
- email (object)
- role (object)
- projects (object)
- business_unit (int64)
- functional_unit (object)
- department (object)
- team (object)
- supervisor (object)

#### Missing Values

- employee_name: 0
- user_id: 0
- email: 0
- role: 0
- projects: 81
- business_unit: 0
- functional_unit: 0
- department: 0
- team: 3
- supervisor: 0

---

# logon.csv

### logon.csv

- Sample Shape: (100, 5)


#### Columns

- id (object)
- date (object)
- user (object)
- pc (object)
- activity (object)

#### Missing Values

- id: 0
- date: 0
- user: 0
- pc: 0
- activity: 0

---

# http.csv

### http.csv

- Sample Shape: (100, 7)


#### Columns

- id (object)
- date (object)
- user (object)
- pc (object)
- url (object)
- activity (object)
- content (object)

#### Missing Values

- id: 0
- date: 0
- user: 0
- pc: 0
- url: 0
- activity: 0
- content: 0

---

# device.csv

### device.csv

- Sample Shape: (100, 6)


#### Columns

- id (object)
- date (object)
- user (object)
- pc (object)
- file_tree (object)
- activity (object)

#### Missing Values

- id: 0
- date: 0
- user: 0
- pc: 0
- file_tree: 45
- activity: 0

---

# file.csv

### file.csv

- Sample Shape: (100, 9)


#### Columns

- id (object)
- date (object)
- user (object)
- pc (object)
- filename (object)
- activity (object)
- to_removable_media (bool)
- from_removable_media (bool)
- content (object)

#### Missing Values

- id: 0
- date: 0
- user: 0
- pc: 0
- filename: 0
- activity: 0
- to_removable_media: 0
- from_removable_media: 0
- content: 0

---

# email.csv

### email.csv

- Sample Shape: (100, 12)


#### Columns

- id (object)
- date (object)
- user (object)
- pc (object)
- to (object)
- cc (object)
- bcc (object)
- from (object)
- activity (object)
- size (int64)
- attachments (object)
- content (object)

#### Missing Values

- id: 0
- date: 0
- user: 0
- pc: 0
- to: 0
- cc: 63
- bcc: 77
- from: 0
- activity: 0
- size: 0
- attachments: 85
- content: 0

---

# psychometric.csv

### psychometric.csv

- Sample Shape: (100, 7)


#### Columns

- employee_name (object)
- user_id (object)
- O (int64)
- C (int64)
- E (int64)
- A (int64)
- N (int64)

#### Missing Values

- employee_name: 0
- user_id: 0
- O: 0
- C: 0
- E: 0
- A: 0
- N: 0

---

# decoy_file.csv

### decoy_file.csv

- Sample Shape: (100, 2)


#### Columns

- decoy_filename (object)
- pc (object)

#### Missing Values

- decoy_filename: 0
- pc: 0

---
