from suricata_module import run_suricata_mode
from vt_module import run_virustotal_mode



def print_menu():
    """Показываю пользователю доступные действия."""
    print("Выберите режим работы программы:")
    print("1. Проверить файл через VirusTotal")
    print("2. Проанализировать логи Suricata")
    print("3. Выход")



def main():
    """Запускаю основное меню программы."""
    while True:
        print_menu()
        choice = input("Введите номер действия: ").strip()

        if choice == "1":
            run_virustotal_mode()
        elif choice == "2":
            run_suricata_mode()
        elif choice == "3":
            print("Работа программы завершена.")
            break
        else:
            print("Некорректный выбор. Попробуйте ещё раз.")

        print()


if __name__ == "__main__":
    main()
