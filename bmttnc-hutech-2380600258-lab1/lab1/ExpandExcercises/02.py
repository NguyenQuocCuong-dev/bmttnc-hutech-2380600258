import re

def tinh_tong_so_nguyen(chuoi):
    cac_so = re.findall(r'-?\d+', chuoi)
    tong_duong = 0
    tong_am = 0
    for s in cac_so:
        so = int(s)
        print(s)
        if so > 0:
            tong_duong += so
        elif so < 0:
            tong_am += so
    return tong_duong, tong_am

chuoi_nhap = input("Nhập chuỗi: ")
duong, am = tinh_tong_so_nguyen(chuoi_nhap)
print(f"Giá trị dương: {duong}. Giá trị âm: {am}.")