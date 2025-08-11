#!/usr/bin/env python3

import jellyfish
from collections import Counter

# -----------------------------------------
# Given keccak256 hash outputs (without the "0x" prefix)
hash1 = "28eddb7e7d1dca66673b339ca554c63603dede0512d6da0300cf782f68a8a260"
hash2 = "2802c80b37293b9b57eb02deb85196103b6b74f0220b0928bb1c1c96f59e04f8"

# -----------------------------------------
# Bit/Hex/Byte Level Analysis Functions
def hex_to_bin(hex_str):
    """Convert hex string to a 256-bit binary string."""
    return bin(int(hex_str, 16))[2:].zfill(256)

bin1 = hex_to_bin(hash1)
bin2 = hex_to_bin(hash2)

def bitwise_xor_diff(bin_a, bin_b):
    """Compute the number of differing bits (Hamming distance)."""
    return sum(1 for a, b in zip(bin_a, bin_b) if a != b)

bit_diff = bitwise_xor_diff(bin1, bin2)
hamming_similarity = (256 - bit_diff) / 256

# Character-level (hex digit) differences
char_diff = sum(1 for a, b in zip(hash1, hash2) if a != b)
char_similarity = (64 - char_diff) / 64

# Byte-level differences
bytes1 = bytes.fromhex(hash1)
bytes2 = bytes.fromhex(hash2)
byte_diff = sum(1 for a, b in zip(bytes1, bytes2) if a != b)
byte_similarity = (32 - byte_diff) / 32

# Chi-square test on XOR result
from scipy.stats import chisquare
xor_result = ''.join('1' if a != b else '0' for a, b in zip(bin1, bin2))
observed = [xor_result.count('0'), xor_result.count('1')]
expected = [256/2, 256/2]  # Expected 50% 0s and 50% 1s for random data
chi2_stat, p_value = chisquare(observed, expected)

print("---- Bit/Hex/Byte Level Analysis ----")
print("Bitwise XOR Difference:", bit_diff, "/ 256 bits")
print("Bitwise Similarity: {:.2%}".format(hamming_similarity))
print("Hex Char-Level Differences:", char_diff, "/ 64 chars")
print("Hex Char Similarity: {:.2%}".format(char_similarity))
print("Byte-Level Differences:", byte_diff, "/ 32 bytes")
print("Byte-Level Similarity: {:.2%}".format(byte_similarity))
print("\nChi-square test results:")
print(f"Chi-square statistic: {chi2_stat:.4f}")
print(f"p-value: {p_value:.4f}")
print(f"Interpretation: {'Random distribution (good)' if p_value > 0.05 else 'Non-random distribution (concerning)'}")

# -----------------------------------------
# String Comparison Algorithms on the hex strings
print("\n---- String Similarity Algorithms ----")

# 1. Levenshtein Distance (raw edit count)
lev_distance = jellyfish.levenshtein_distance(hash1, hash2)
print("Levenshtein Distance:", lev_distance)

# 2. Needleman-Wunsch Global Alignment
def needleman_wunsch(seq1, seq2, match=1, mismatch=-1, gap=-1):
    n = len(seq1)
    m = len(seq2)
    dp = [[0]*(m+1) for _ in range(n+1)]
    for i in range(1, n+1):
        dp[i][0] = i * gap
    for j in range(1, m+1):
        dp[0][j] = j * gap
    for i in range(1, n+1):
        for j in range(1, m+1):
            score_diag = dp[i-1][j-1] + (match if seq1[i-1] == seq2[j-1] else mismatch)
            score_up = dp[i-1][j] + gap
            score_left = dp[i][j-1] + gap
            dp[i][j] = max(score_diag, score_up, score_left)
    return dp[n][m]

nw_score = needleman_wunsch(hash1, hash2)
print("Needleman-Wunsch Score:", nw_score)

# 3. Smith-Waterman Local Alignment
def smith_waterman(seq1, seq2, match=1, mismatch=-1, gap=-1):
    n = len(seq1)
    m = len(seq2)
    dp = [[0]*(m+1) for _ in range(n+1)]
    max_score = 0
    for i in range(1, n+1):
        for j in range(1, m+1):
            score_diag = dp[i-1][j-1] + (match if seq1[i-1] == seq2[j-1] else mismatch)
            score_up = dp[i-1][j] + gap
            score_left = dp[i][j-1] + gap
            dp[i][j] = max(0, score_diag, score_up, score_left)
            max_score = max(max_score, dp[i][j])
    return max_score

sw_score = smith_waterman(hash1, hash2)
print("Smith-Waterman Score:", sw_score)

# 4. Needleman-Wunsch Gotoh (Global Alignment with Affine Gap Penalty)
def needleman_wunsch_gotoh(seq1, seq2, match=1, mismatch=-1, gap_open=-2, gap_extend=-0.5):
    n, m = len(seq1), len(seq2)
    
    # Initialize matrices with proper values
    M = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Match/mismatch scores
    I = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Gap in seq1 (horizontal)
    J = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Gap in seq2 (vertical)
    
    # Initialize first row and column
    for i in range(1, n+1):
        M[i][0] = gap_open + (i-1) * gap_extend
        I[i][0] = gap_open + (i-1) * gap_extend
        J[i][0] = float('-inf')  # Cannot start with vertical gap after horizontal
        
    for j in range(1, m+1):
        M[0][j] = gap_open + (j-1) * gap_extend
        I[0][j] = float('-inf')  # Cannot start with horizontal gap after vertical
        J[0][j] = gap_open + (j-1) * gap_extend
    
    # Fill the matrices
    for i in range(1, n+1):
        for j in range(1, m+1):
            score = match if seq1[i-1] == seq2[j-1] else mismatch
            
            # Match/mismatch from any state
            M[i][j] = score + max(M[i-1][j-1], I[i-1][j-1], J[i-1][j-1])
            
            # Gap in seq1 (horizontal)
            I[i][j] = max(M[i-1][j] + gap_open, I[i-1][j] + gap_extend)
            
            # Gap in seq2 (vertical)
            J[i][j] = max(M[i][j-1] + gap_open, J[i][j-1] + gap_extend)
    
    # Return best score from any state
    return max(M[n][m], I[n][m], J[n][m])

nw_gotoh_score = needleman_wunsch_gotoh(hash1, hash2)
print("Needleman-Wunsch Gotoh Score:", nw_gotoh_score)

# 5. Smith-Waterman Gotoh (Local Alignment with Affine Gap Penalty)
def smith_waterman_gotoh(seq1, seq2, match=1, mismatch=-1, gap_open=-2, gap_extend=-0.5):
    n, m = len(seq1), len(seq2)
    
    # Initialize matrices
    M = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Match/mismatch scores
    I = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Gap in seq1 (horizontal)
    J = [[0 for _ in range(m+1)] for _ in range(n+1)]  # Gap in seq2 (vertical)
    
    max_score = 0
    
    # Fill the matrices
    for i in range(1, n+1):
        for j in range(1, m+1):
            score = match if seq1[i-1] == seq2[j-1] else mismatch
            
            # Match/mismatch
            M[i][j] = score + max(0, M[i-1][j-1], I[i-1][j-1], J[i-1][j-1])
            
            # Gap in seq1
            I[i][j] = max(0, M[i-1][j] + gap_open, I[i-1][j] + gap_extend)
            
            # Gap in seq2
            J[i][j] = max(0, M[i][j-1] + gap_open, J[i][j-1] + gap_extend)
            
            # Track maximum score for local alignment
            current_max = max(M[i][j], I[i][j], J[i][j])
            max_score = max(max_score, current_max)
    
    return max_score

sw_gotoh_score = smith_waterman_gotoh(hash1, hash2)
print("Smith-Waterman Gotoh Score:", sw_gotoh_score)

# 6. Smith-Waterman Gotoh Windowed Affine
def smith_waterman_gotoh_windowed(seq1, seq2, match=1, mismatch=-1, gap_open=-2, gap_extend=-0.5, window_size=10):
    """
    Implements the Smith-Waterman algorithm with affine gap penalties and windowed optimization.
    The window optimization restricts the search space to a diagonal band.
    """
    n, m = len(seq1), len(seq2)
    
    # Initialize matrices
    M = [[0 for _ in range(m+1)] for _ in range(n+1)]
    I = [[0 for _ in range(m+1)] for _ in range(n+1)]
    J = [[0 for _ in range(m+1)] for _ in range(n+1)]
    
    max_score = 0
    
    # Fill the matrices
    for i in range(1, n+1):
        # Calculate window boundaries
        j_start = max(1, i - window_size)
        j_end = min(m + 1, i + window_size + 1)
        
        for j in range(j_start, j_end):
            score = match if seq1[i-1] == seq2[j-1] else mismatch
            
            # Match/mismatch
            M[i][j] = score + max(0, M[i-1][j-1], I[i-1][j-1], J[i-1][j-1])
            
            # Gap in seq1
            I[i][j] = max(0, M[i-1][j] + gap_open, I[i-1][j] + gap_extend)
            
            # Gap in seq2
            J[i][j] = max(0, M[i][j-1] + gap_open, J[i][j-1] + gap_extend)
            
            # Track maximum score
            current_max = max(M[i][j], I[i][j], J[i][j])
            max_score = max(max_score, current_max)
    
    return max_score

sw_gotoh_windowed_score = smith_waterman_gotoh_windowed(hash1, hash2)
print("Smith-Waterman Gotoh Windowed Affine Score:", sw_gotoh_windowed_score)

# 7. Jaro Similarity 
jaro_sim = jellyfish.jaro_similarity(hash1, hash2)
print("Jaro Similarity:", jaro_sim)

# 8. Jaro-Winkler Similarity
jaro_winkler_sim = jellyfish.jaro_winkler_similarity(hash1, hash2)
print("Jaro-Winkler Similarity:", jaro_winkler_sim)

# 9. Q-grams Distance (using q=2) with Counter for efficiency
def qgram_distance(seq1, seq2, q=2):
    """
    Calculate q-gram distance between two sequences.
    Returns a value between 0 (identical) and 1 (completely different).
    """
    if len(seq1) < q or len(seq2) < q:
        return 1.0  # Maximum distance if sequences too short
        
    # Generate q-grams efficiently
    q1 = [seq1[i:i+q] for i in range(len(seq1)-q+1)]
    q2 = [seq2[i:i+q] for i in range(len(seq2)-q+1)]
    
    # Count q-grams
    counter1 = Counter(q1)
    counter2 = Counter(q2)
    
    # Calculate common q-grams (intersection of multisets)
    common = sum((counter1 & counter2).values())
    total = len(q1) + len(q2)
    
    similarity = (2 * common) / total if total > 0 else 1.0
    return 1.0 - similarity

qgram_dist = qgram_distance(hash1, hash2)
print("Q-grams Distance (q=2):", qgram_dist)
