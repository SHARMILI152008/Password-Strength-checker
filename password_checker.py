import re
from typing import Tuple

class PasswordStrengthChecker:
    """
    A utility class to check the strength of passwords.
    Evaluates passwords based on multiple criteria.
    """
    
    # Strength levels
    STRENGTH_LEVELS = {
        'Very Weak': 0,
        'Weak': 1,
        'Fair': 2,
        'Good': 3,
        'Strong': 4,
        'Very Strong': 5
    }
    
    @staticmethod
    def check_length(password: str) -> Tuple[int, str]:
        """Check password length."""
        length = len(password)
        if length < 6:
            return 0, "Too short (minimum 8 characters recommended)"
        elif length < 8:
            return 1, "Short (8+ characters recommended)"
        elif length < 12:
            return 2, "Adequate length"
        else:
            return 3, "Good length"
    
    @staticmethod
    def has_uppercase(password: str) -> bool:
        """Check if password contains uppercase letters."""
        return bool(re.search(r'[A-Z]', password))
    
    @staticmethod
    def has_lowercase(password: str) -> bool:
        """Check if password contains lowercase letters."""
        return bool(re.search(r'[a-z]', password))
    
    @staticmethod
    def has_digits(password: str) -> bool:
        """Check if password contains digits."""
        return bool(re.search(r'\d', password))
    
    @staticmethod
    def has_special_chars(password: str) -> bool:
        """Check if password contains special characters."""
        return bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?]', password))
    
    @staticmethod
    def check_common_patterns(password: str) -> bool:
        """Check if password contains common weak patterns."""
        weak_patterns = [
            'password', '123456', '12345678', 'qwerty',
            'abc123', 'letmein', 'welcome', 'monkey',
            'dragon', 'master', 'sunshine'
        ]
        return password.lower() in weak_patterns
    
    @classmethod
    def evaluate(cls, password: str) -> dict:
        """
        Evaluate overall password strength.
        
        Args:
            password: The password to evaluate
            
        Returns:
            Dictionary containing strength assessment
        """
        if not password:
            return {
                'strength': 'Very Weak',
                'score': 0,
                'feedback': ['Password cannot be empty'],
                'details': {}
            }
        
        feedback = []
        score = 0
        details = {}
        
        # Check length
        length_score, length_msg = cls.check_length(password)
        score += length_score
        details['length'] = length_msg
        
        # Check character types
        has_upper = cls.has_uppercase(password)
        has_lower = cls.has_lowercase(password)
        has_digit = cls.has_digits(password)
        has_special = cls.has_special_chars(password)
        
        details['uppercase'] = has_upper
        details['lowercase'] = has_lower
        details['digits'] = has_digit
        details['special_characters'] = has_special
        
        if not has_upper:
            feedback.append("Add uppercase letters (A-Z)")
        else:
            score += 1
        
        if not has_lower:
            feedback.append("Add lowercase letters (a-z)")
        else:
            score += 1
        
        if not has_digit:
            feedback.append("Add numbers (0-9)")
        else:
            score += 1
        
        if not has_special:
            feedback.append("Add special characters (!@#$%^&*)")
        else:
            score += 1
        
        # Check for common patterns
        if cls.check_common_patterns(password):
            feedback.append("Avoid common passwords")
            score = max(0, score - 2)
            details['common_pattern'] = True
        else:
            details['common_pattern'] = False
        
        # Determine strength level
        if score <= 1:
            strength = 'Very Weak'
        elif score <= 2:
            strength = 'Weak'
        elif score <= 3:
            strength = 'Fair'
        elif score <= 4:
            strength = 'Good'
        elif score <= 5:
            strength = 'Strong'
        else:
            strength = 'Very Strong'
        
        return {
            'strength': strength,
            'score': min(score, 6),  # Cap at 6
            'feedback': feedback,
            'details': details
        }


def display_result(result: dict) -> None:
    """Display password strength evaluation in a formatted way."""
    print("\n" + "="*50)
    print("PASSWORD STRENGTH ANALYSIS")
    print("="*50)
    
    strength = result['strength']
    score = result['score']
    
    # Color coding (text-based)
    strength_colors = {
        'Very Weak': '🔴',
        'Weak': '🟠',
        'Fair': '🟡',
        'Good': '🟢',
        'Strong': '🟢',
        'Very Strong': '✅'
    }
    
    print(f"\nStrength Level: {strength_colors.get(strength, '')} {strength}")
    print(f"Score: {score}/6")
    
    # Display details
    print("\nPassword Details:")
    print(f"  ✓ Length: {result['details']['length']}")
    print(f"  {'✓' if result['details']['uppercase'] else '✗'} Uppercase letters: {result['details']['uppercase']}")
    print(f"  {'✓' if result['details']['lowercase'] else '✗'} Lowercase letters: {result['details']['lowercase']}")
    print(f"  {'✓' if result['details']['digits'] else '✗'} Numbers: {result['details']['digits']}")
    print(f"  {'✓' if result['details']['special_characters'] else '✗'} Special characters: {result['details']['special_characters']}")
    print(f"  {'✗' if result['details']['common_pattern'] else '✓'} Common pattern: {'Found (weak)' if result['details']['common_pattern'] else 'Not found'}")
    
    # Display feedback
    if result['feedback']:
        print("\nRecommendations:")
        for i, suggestion in enumerate(result['feedback'], 1):
            print(f"  {i}. {suggestion}")
    else:
        print("\n✅ Great! Your password is strong.")
    
    print("="*50 + "\n")


def main():
    """Main function to run the password strength checker."""
    print("\n" + "="*50)
    print("PASSWORD STRENGTH CHECKER")
    print("="*50)
    
    while True:
        password = input("\nEnter a password to check (or 'quit' to exit): ")
        
        if password.lower() == 'quit':
            print("Goodbye!")
            break
        
        result = PasswordStrengthChecker.evaluate(password)
        display_result(result)


if __name__ == "__main__":
    main()
