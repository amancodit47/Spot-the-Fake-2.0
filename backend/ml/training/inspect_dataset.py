from ucimlrepo import fetch_ucirepo


print("Downloading PhiUSIIL Phishing URL Dataset...")

dataset = fetch_ucirepo(id=967)

X = dataset.data.features
y = dataset.data.targets

print("\n===== DATASET SHAPE =====")
print("Features:", X.shape)
print("Target:", y.shape)

print("\n===== FEATURES =====")
for column in X.columns:
    print(column)

print("\n===== TARGET =====")
print(y.head())

print("\n===== TARGET DISTRIBUTION =====")
print(y.value_counts())

print("\n===== DATA TYPES =====")
print(X.dtypes)