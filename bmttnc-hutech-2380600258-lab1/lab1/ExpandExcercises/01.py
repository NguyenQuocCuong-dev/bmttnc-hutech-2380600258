import itertools

danh_sach = [1, 2, 3]
hoan_vi = list(itertools.permutations(danh_sach))

print("Tất cả các hoán vị của danh sách [1, 2, 3]:")
for item in hoan_vi:
    print(item)