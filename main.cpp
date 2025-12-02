#include <iostream>
#include <string>
#include <cctype>
#include <limits> // Required for clearing input buffer

// --- Function Prototypes ---
std::string vigenereEncrypt(const std::string& plaintext, const std::string& key);
std::string vigenereDecrypt(const std::string& ciphertext, const std::string& key);
std::string normalizeKey(const std::string& key);
void displayMenu();
void runCipher();


// --- Main Encryption Function ---
std::string vigenereEncrypt(const std::string& plaintext, const std::string& key) {
    std::string ciphertext = "";
    std::string normalized_key = normalizeKey(key);
    int key_index = 0;
    int key_len = normalized_key.length();

    for (char ch : plaintext) {
        if (std::isalpha(ch)) {
            char base = std::isupper(ch) ? 'A' : 'a';
            int p_char_value = ch - base;
            int k_shift = normalized_key[key_index % key_len] - 'A';
            
            // Encryption: (P + K) mod 26
            int c_char_value = (p_char_value + k_shift) % 26;
            
            ciphertext += (char)(c_char_value + base);
            key_index++;
        } else {
            ciphertext += ch;
        }
    }

    return ciphertext;
}


// --- Main Decryption Function ---
std::string vigenereDecrypt(const std::string& ciphertext, const std::string& key) {
    std::string plaintext = "";
    std::string normalized_key = normalizeKey(key);
    int key_index = 0;
    int key_len = normalized_key.length();

    for (char ch : ciphertext) {
        if (std::isalpha(ch)) {
            char base = std::isupper(ch) ? 'A' : 'a';
            int c_char_value = ch - base;
            int k_shift = normalized_key[key_index % key_len] - 'A';
            
            // Decryption: (C - K + 26) mod 26
            int p_char_value = (c_char_value - k_shift + 26) % 26;
            
            plaintext += (char)(p_char_value + base);
            key_index++;
        } else {
            plaintext += ch;
        }
    }

    return plaintext;
}


// --- Key Normalization Helper Function ---
std::string normalizeKey(const std::string& key) {
    std::string normalized_key = "";
    for (char ch : key) {
        if (std::isalpha(ch)) {
            normalized_key += std::toupper(ch);
        }
    }
    if (normalized_key.empty()) {
        return "A";
    }
    return normalized_key;
}


// --- Interface Functions ---

void displayHeader() {
    std::cout << "\n============================================================================\n";
    std::cout << "      🌟 COMPUTER SECURITY [CSC662] - V I G E N È R E   C I P H E R 🌟\n";
    std::cout << "============================================================================\n";
}

void displayMenu() {
    std::cout << "\n------------------- M E N U -------------------\n";
    std::cout << "1. Encrypt Message\n";
    std::cout << "2. Decrypt Message\n";
    std::cout << "3. Exit Program\n";
    std::cout << "-----------------------------------------------\n";
    std::cout << "Enter your choice (1-3): ";
}

void runCipher() {
    int choice;
    std::string input_text, key;
    std::string line_separator = "-----------------------------------------------";

    // Main loop for continuous operation
    while (true) {
        displayMenu();
        if (!(std::cin >> choice)) {
            // Handle non-integer input gracefully
            std::cout << "\n🚨 Invalid input. Please enter a number (1, 2, or 3).\n";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            continue;
        }
        
        // Consume the rest of the line, necessary after using >>
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n'); 

        if (choice == 3) {
            std::cout << "\n===============================================\n";
            std::cout << "✨ Thank you for using the Vigenère Cipher system! ✨\n";
            std::cout << "===============================================\n";
            break;
        }
        
        if (choice == 1 || choice == 2) {
            // Get Key from User
            std::cout << line_separator << "\n";
            std::cout << "🔑 Enter the KEY (e.g., SECURITY): ";
            std::getline(std::cin, key);

            if (normalizeKey(key) == "A" && key != "A" && key != "a") {
                std::cout << "⚠️ Warning: Key contained no letters. Using default key 'A'.\n";
            }
            
            // Get Text from User
            if (choice == 1) {
                std::cout << "📝 Enter the PLAINTEXT to encrypt: ";
            } else { // choice == 2
                std::cout << "🔒 Enter the CIPHERTEXT to decrypt: ";
            }
            std::getline(std::cin, input_text);
            
            std::string output_text;
            
            // Perform Operation
            std::cout << line_separator << "\n";
            if (choice == 1) {
                output_text = vigenereEncrypt(input_text, key);
                std::cout << "✨ Encrypted Ciphertext: " << output_text << "\n";
            } else { // choice == 2
                output_text = vigenereDecrypt(input_text, key);
                std::cout << "🔓 Decrypted Plaintext:  " << output_text << "\n";
            }
            std::cout << line_separator << "\n";

        } else {
            std::cout << "\n🚫 Invalid choice. Please enter 1, 2, or 3.\n";
        }
    }
}

// --- Main Program Execution ---
int main() {
    displayHeader();
    runCipher();
    return 0;
}