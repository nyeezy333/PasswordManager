import java.io.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.*;

public class PasswordGenerator {

    private static final String LOWER = "abcdefghijklmnopqrstuvwxyz";
    private static final String UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String DIGITS = "0123456789";
    private static final String SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/";
    private static final String ALL_CHARS = LOWER + UPPER + DIGITS + SYMBOLS;

    private static final String FILE_NAME = "userRandomStrings.properties"; // file to store random strings
    private static final Map<String, String> userRandomStrings = new HashMap<>();

    // Load random strings from file
    public static void loadUserRandomStrings() {
        Properties props = new Properties();
        try (FileInputStream fis = new FileInputStream(FILE_NAME)) {
            props.load(fis);
            for (String key : props.stringPropertyNames()) {
                userRandomStrings.put(key, props.getProperty(key));
            }
        } catch (IOException e) {
            // file may not exist on first run → ignore
        }
    }

    // Save random strings to file
    public static void saveUserRandomStrings() {
        Properties props = new Properties();
        props.putAll(userRandomStrings);
        try (FileOutputStream fos = new FileOutputStream(FILE_NAME)) {
            props.store(fos, "Stored user random strings");
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    // Generate high-entropy random string
    public static String generateHighEntropyRandomString(int length) {
        SecureRandom secureRandom = new SecureRandom();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length; i++) {
            sb.append(ALL_CHARS.charAt(secureRandom.nextInt(ALL_CHARS.length())));
        }
        return sb.toString();
    }

    // Get (or create) random string for a user
    public static String getUserRandomString(String username) {
        if (!userRandomStrings.containsKey(username)) {
            String randomStr = generateHighEntropyRandomString(32);
            userRandomStrings.put(username, randomStr);
            saveUserRandomStrings(); // persist immediately
        }
        return userRandomStrings.get(username);
    }

    // SHA256 hash
    public static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes());
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    // Generate password
    public static String generatePassword(String username, String website, String pin, int length) {
        String randomStr = getUserRandomString(username);  // load from persisted file
        String combined = randomStr + website + pin;
        String hashed = sha256(combined);

        List<Character> password = new ArrayList<>();

        // Guarantee at least one of each type
        password.add(LOWER.charAt(Integer.parseInt(hashed.substring(0, 2), 16) % LOWER.length()));
        password.add(UPPER.charAt(Integer.parseInt(hashed.substring(2, 4), 16) % UPPER.length()));
        password.add(DIGITS.charAt(Integer.parseInt(hashed.substring(4, 6), 16) % DIGITS.length()));
        password.add(SYMBOLS.charAt(Integer.parseInt(hashed.substring(6, 8), 16) % SYMBOLS.length()));

        // Fill the rest deterministically
        for (int i = 4; i < length; i++) {
            int idx = Integer.parseInt(hashed.substring(i * 2, i * 2 + 2), 16) % ALL_CHARS.length();
            password.add(ALL_CHARS.charAt(idx));
        }

        // Deterministic shuffle
        long seed = Long.parseLong(hashed.substring(0, 8), 16);
        Collections.shuffle(password, new Random(seed));

        // Convert to string
        StringBuilder finalPassword = new StringBuilder();
        for (char c : password) {
            finalPassword.append(c);
        }
        return finalPassword.toString();
    }

    // Demo
    public static void main(String[] args) {
        loadUserRandomStrings(); // load stored random strings at startup

        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter username: ");
        String username = scanner.nextLine();

        System.out.print("Enter website: ");
        String website = scanner.nextLine();

        System.out.print("Enter PIN: ");
        String pin = scanner.nextLine();

        String password = generatePassword(username, website, pin, 14);
        System.out.println("Password: " + password);
    }
}
