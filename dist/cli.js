#!/usr/bin/env node
import { parseArgs } from "node:util";
import { closeSync, existsSync, lstatSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
// src/core/types.ts
var SEVERITY_RANK = {
	critical: 4,
	high: 3,
	medium: 2,
	low: 1,
	info: 0
};
function maxSeverity(a, b) {
	return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}
// node_modules/jsonc-parser/lib/esm/impl/scanner.js
/**
* Creates a JSON scanner on the given text.
* If ignoreTrivia is set, whitespaces or comments are ignored.
*/
function createScanner(text, ignoreTrivia = false) {
	const len = text.length;
	let pos = 0, value = "", tokenOffset = 0, token = 16, lineNumber = 0, lineStartOffset = 0, tokenLineStartOffset = 0, prevTokenLineStartOffset = 0, scanError = 0;
	function scanHexDigits(count, exact) {
		let digits = 0;
		let value = 0;
		while (digits < count || !exact) {
			let ch = text.charCodeAt(pos);
			if (ch >= 48 && ch <= 57) value = value * 16 + ch - 48;
			else if (ch >= 65 && ch <= 70) value = value * 16 + ch - 65 + 10;
			else if (ch >= 97 && ch <= 102) value = value * 16 + ch - 97 + 10;
			else break;
			pos++;
			digits++;
		}
		if (digits < count) value = -1;
		return value;
	}
	function setPosition(newPosition) {
		pos = newPosition;
		value = "";
		tokenOffset = 0;
		token = 16;
		scanError = 0;
	}
	function scanNumber() {
		let start = pos;
		if (text.charCodeAt(pos) === 48) pos++;
		else {
			pos++;
			while (pos < text.length && isDigit$1(text.charCodeAt(pos))) pos++;
		}
		if (pos < text.length && text.charCodeAt(pos) === 46) {
			pos++;
			if (pos < text.length && isDigit$1(text.charCodeAt(pos))) {
				pos++;
				while (pos < text.length && isDigit$1(text.charCodeAt(pos))) pos++;
			} else {
				scanError = 3;
				return text.substring(start, pos);
			}
		}
		let end = pos;
		if (pos < text.length && (text.charCodeAt(pos) === 69 || text.charCodeAt(pos) === 101)) {
			pos++;
			if (pos < text.length && text.charCodeAt(pos) === 43 || text.charCodeAt(pos) === 45) pos++;
			if (pos < text.length && isDigit$1(text.charCodeAt(pos))) {
				pos++;
				while (pos < text.length && isDigit$1(text.charCodeAt(pos))) pos++;
				end = pos;
			} else scanError = 3;
		}
		return text.substring(start, end);
	}
	function scanString() {
		let result = "", start = pos;
		while (true) {
			if (pos >= len) {
				result += text.substring(start, pos);
				scanError = 2;
				break;
			}
			const ch = text.charCodeAt(pos);
			if (ch === 34) {
				result += text.substring(start, pos);
				pos++;
				break;
			}
			if (ch === 92) {
				result += text.substring(start, pos);
				pos++;
				if (pos >= len) {
					scanError = 2;
					break;
				}
				switch (text.charCodeAt(pos++)) {
					case 34:
						result += "\"";
						break;
					case 92:
						result += "\\";
						break;
					case 47:
						result += "/";
						break;
					case 98:
						result += "\b";
						break;
					case 102:
						result += "\f";
						break;
					case 110:
						result += "\n";
						break;
					case 114:
						result += "\r";
						break;
					case 116:
						result += "	";
						break;
					case 117:
						const ch3 = scanHexDigits(4, true);
						if (ch3 >= 0) result += String.fromCharCode(ch3);
						else scanError = 4;
						break;
					default: scanError = 5;
				}
				start = pos;
				continue;
			}
			if (ch >= 0 && ch <= 31) {
				if (isLineBreak(ch)) {
					result += text.substring(start, pos);
					scanError = 2;
					break;
				} else scanError = 6;
			}
			pos++;
		}
		return result;
	}
	function scanNext() {
		value = "";
		scanError = 0;
		tokenOffset = pos;
		lineStartOffset = lineNumber;
		prevTokenLineStartOffset = tokenLineStartOffset;
		if (pos >= len) {
			tokenOffset = len;
			return token = 17;
		}
		let code = text.charCodeAt(pos);
		if (isWhiteSpace(code)) {
			do {
				pos++;
				value += String.fromCharCode(code);
				code = text.charCodeAt(pos);
			} while (isWhiteSpace(code));
			return token = 15;
		}
		if (isLineBreak(code)) {
			pos++;
			value += String.fromCharCode(code);
			if (code === 13 && text.charCodeAt(pos) === 10) {
				pos++;
				value += "\n";
			}
			lineNumber++;
			tokenLineStartOffset = pos;
			return token = 14;
		}
		switch (code) {
			case 123:
				pos++;
				return token = 1;
			case 125:
				pos++;
				return token = 2;
			case 91:
				pos++;
				return token = 3;
			case 93:
				pos++;
				return token = 4;
			case 58:
				pos++;
				return token = 6;
			case 44:
				pos++;
				return token = 5;
			case 34:
				pos++;
				value = scanString();
				return token = 10;
			case 47:
				const start = pos - 1;
				if (text.charCodeAt(pos + 1) === 47) {
					pos += 2;
					while (pos < len) {
						if (isLineBreak(text.charCodeAt(pos))) break;
						pos++;
					}
					value = text.substring(start, pos);
					return token = 12;
				}
				if (text.charCodeAt(pos + 1) === 42) {
					pos += 2;
					const safeLength = len - 1;
					let commentClosed = false;
					while (pos < safeLength) {
						const ch = text.charCodeAt(pos);
						if (ch === 42 && text.charCodeAt(pos + 1) === 47) {
							pos += 2;
							commentClosed = true;
							break;
						}
						pos++;
						if (isLineBreak(ch)) {
							if (ch === 13 && text.charCodeAt(pos) === 10) pos++;
							lineNumber++;
							tokenLineStartOffset = pos;
						}
					}
					if (!commentClosed) {
						pos++;
						scanError = 1;
					}
					value = text.substring(start, pos);
					return token = 13;
				}
				value += String.fromCharCode(code);
				pos++;
				return token = 16;
			case 45:
				value += String.fromCharCode(code);
				pos++;
				if (pos === len || !isDigit$1(text.charCodeAt(pos))) return token = 16;
			case 48:
			case 49:
			case 50:
			case 51:
			case 52:
			case 53:
			case 54:
			case 55:
			case 56:
			case 57:
				value += scanNumber();
				return token = 11;
			default:
				while (pos < len && isUnknownContentCharacter(code)) {
					pos++;
					code = text.charCodeAt(pos);
				}
				if (tokenOffset !== pos) {
					value = text.substring(tokenOffset, pos);
					switch (value) {
						case "true": return token = 8;
						case "false": return token = 9;
						case "null": return token = 7;
					}
					return token = 16;
				}
				value += String.fromCharCode(code);
				pos++;
				return token = 16;
		}
	}
	function isUnknownContentCharacter(code) {
		if (isWhiteSpace(code) || isLineBreak(code)) return false;
		switch (code) {
			case 125:
			case 93:
			case 123:
			case 91:
			case 34:
			case 58:
			case 44:
			case 47: return false;
		}
		return true;
	}
	function scanNextNonTrivia() {
		let result;
		do
			result = scanNext();
		while (result >= 12 && result <= 15);
		return result;
	}
	return {
		setPosition,
		getPosition: () => pos,
		scan: ignoreTrivia ? scanNextNonTrivia : scanNext,
		getToken: () => token,
		getTokenValue: () => value,
		getTokenOffset: () => tokenOffset,
		getTokenLength: () => pos - tokenOffset,
		getTokenStartLine: () => lineStartOffset,
		getTokenStartCharacter: () => tokenOffset - prevTokenLineStartOffset,
		getTokenError: () => scanError
	};
}
function isWhiteSpace(ch) {
	return ch === 32 || ch === 9;
}
function isLineBreak(ch) {
	return ch === 10 || ch === 13;
}
function isDigit$1(ch) {
	return ch >= 48 && ch <= 57;
}
var CharacterCodes;
(function(CharacterCodes) {
	CharacterCodes[CharacterCodes["lineFeed"] = 10] = "lineFeed";
	CharacterCodes[CharacterCodes["carriageReturn"] = 13] = "carriageReturn";
	CharacterCodes[CharacterCodes["space"] = 32] = "space";
	CharacterCodes[CharacterCodes["_0"] = 48] = "_0";
	CharacterCodes[CharacterCodes["_1"] = 49] = "_1";
	CharacterCodes[CharacterCodes["_2"] = 50] = "_2";
	CharacterCodes[CharacterCodes["_3"] = 51] = "_3";
	CharacterCodes[CharacterCodes["_4"] = 52] = "_4";
	CharacterCodes[CharacterCodes["_5"] = 53] = "_5";
	CharacterCodes[CharacterCodes["_6"] = 54] = "_6";
	CharacterCodes[CharacterCodes["_7"] = 55] = "_7";
	CharacterCodes[CharacterCodes["_8"] = 56] = "_8";
	CharacterCodes[CharacterCodes["_9"] = 57] = "_9";
	CharacterCodes[CharacterCodes["a"] = 97] = "a";
	CharacterCodes[CharacterCodes["b"] = 98] = "b";
	CharacterCodes[CharacterCodes["c"] = 99] = "c";
	CharacterCodes[CharacterCodes["d"] = 100] = "d";
	CharacterCodes[CharacterCodes["e"] = 101] = "e";
	CharacterCodes[CharacterCodes["f"] = 102] = "f";
	CharacterCodes[CharacterCodes["g"] = 103] = "g";
	CharacterCodes[CharacterCodes["h"] = 104] = "h";
	CharacterCodes[CharacterCodes["i"] = 105] = "i";
	CharacterCodes[CharacterCodes["j"] = 106] = "j";
	CharacterCodes[CharacterCodes["k"] = 107] = "k";
	CharacterCodes[CharacterCodes["l"] = 108] = "l";
	CharacterCodes[CharacterCodes["m"] = 109] = "m";
	CharacterCodes[CharacterCodes["n"] = 110] = "n";
	CharacterCodes[CharacterCodes["o"] = 111] = "o";
	CharacterCodes[CharacterCodes["p"] = 112] = "p";
	CharacterCodes[CharacterCodes["q"] = 113] = "q";
	CharacterCodes[CharacterCodes["r"] = 114] = "r";
	CharacterCodes[CharacterCodes["s"] = 115] = "s";
	CharacterCodes[CharacterCodes["t"] = 116] = "t";
	CharacterCodes[CharacterCodes["u"] = 117] = "u";
	CharacterCodes[CharacterCodes["v"] = 118] = "v";
	CharacterCodes[CharacterCodes["w"] = 119] = "w";
	CharacterCodes[CharacterCodes["x"] = 120] = "x";
	CharacterCodes[CharacterCodes["y"] = 121] = "y";
	CharacterCodes[CharacterCodes["z"] = 122] = "z";
	CharacterCodes[CharacterCodes["A"] = 65] = "A";
	CharacterCodes[CharacterCodes["B"] = 66] = "B";
	CharacterCodes[CharacterCodes["C"] = 67] = "C";
	CharacterCodes[CharacterCodes["D"] = 68] = "D";
	CharacterCodes[CharacterCodes["E"] = 69] = "E";
	CharacterCodes[CharacterCodes["F"] = 70] = "F";
	CharacterCodes[CharacterCodes["G"] = 71] = "G";
	CharacterCodes[CharacterCodes["H"] = 72] = "H";
	CharacterCodes[CharacterCodes["I"] = 73] = "I";
	CharacterCodes[CharacterCodes["J"] = 74] = "J";
	CharacterCodes[CharacterCodes["K"] = 75] = "K";
	CharacterCodes[CharacterCodes["L"] = 76] = "L";
	CharacterCodes[CharacterCodes["M"] = 77] = "M";
	CharacterCodes[CharacterCodes["N"] = 78] = "N";
	CharacterCodes[CharacterCodes["O"] = 79] = "O";
	CharacterCodes[CharacterCodes["P"] = 80] = "P";
	CharacterCodes[CharacterCodes["Q"] = 81] = "Q";
	CharacterCodes[CharacterCodes["R"] = 82] = "R";
	CharacterCodes[CharacterCodes["S"] = 83] = "S";
	CharacterCodes[CharacterCodes["T"] = 84] = "T";
	CharacterCodes[CharacterCodes["U"] = 85] = "U";
	CharacterCodes[CharacterCodes["V"] = 86] = "V";
	CharacterCodes[CharacterCodes["W"] = 87] = "W";
	CharacterCodes[CharacterCodes["X"] = 88] = "X";
	CharacterCodes[CharacterCodes["Y"] = 89] = "Y";
	CharacterCodes[CharacterCodes["Z"] = 90] = "Z";
	CharacterCodes[CharacterCodes["asterisk"] = 42] = "asterisk";
	CharacterCodes[CharacterCodes["backslash"] = 92] = "backslash";
	CharacterCodes[CharacterCodes["closeBrace"] = 125] = "closeBrace";
	CharacterCodes[CharacterCodes["closeBracket"] = 93] = "closeBracket";
	CharacterCodes[CharacterCodes["colon"] = 58] = "colon";
	CharacterCodes[CharacterCodes["comma"] = 44] = "comma";
	CharacterCodes[CharacterCodes["dot"] = 46] = "dot";
	CharacterCodes[CharacterCodes["doubleQuote"] = 34] = "doubleQuote";
	CharacterCodes[CharacterCodes["minus"] = 45] = "minus";
	CharacterCodes[CharacterCodes["openBrace"] = 123] = "openBrace";
	CharacterCodes[CharacterCodes["openBracket"] = 91] = "openBracket";
	CharacterCodes[CharacterCodes["plus"] = 43] = "plus";
	CharacterCodes[CharacterCodes["slash"] = 47] = "slash";
	CharacterCodes[CharacterCodes["formFeed"] = 12] = "formFeed";
	CharacterCodes[CharacterCodes["tab"] = 9] = "tab";
})(CharacterCodes || (CharacterCodes = {}));
new Array(20).fill(0).map((_, index) => {
	return " ".repeat(index);
});
var maxCachedValues = 200;
new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\n" + " ".repeat(index);
}), new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\r" + " ".repeat(index);
}), new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\r\n" + " ".repeat(index);
}), new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\n" + "	".repeat(index);
}), new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\r" + "	".repeat(index);
}), new Array(maxCachedValues).fill(0).map((_, index) => {
	return "\r\n" + "	".repeat(index);
});
// node_modules/jsonc-parser/lib/esm/impl/parser.js
var ParseOptions;
(function(ParseOptions) {
	ParseOptions.DEFAULT = { allowTrailingComma: false };
})(ParseOptions || (ParseOptions = {}));
/**
* Parses the given text and returns a tree representation the JSON content. On invalid input, the parser tries to be as fault tolerant as possible, but still return a result.
*/
function parseTree$1(text, errors = [], options = ParseOptions.DEFAULT) {
	let currentParent = {
		type: "array",
		offset: -1,
		length: -1,
		children: [],
		parent: void 0
	};
	function ensurePropertyComplete(endOffset) {
		if (currentParent.type === "property") {
			currentParent.length = endOffset - currentParent.offset;
			currentParent = currentParent.parent;
		}
	}
	function onValue(valueNode) {
		currentParent.children.push(valueNode);
		return valueNode;
	}
	visit(text, {
		onObjectBegin: (offset) => {
			currentParent = onValue({
				type: "object",
				offset,
				length: -1,
				parent: currentParent,
				children: []
			});
		},
		onObjectProperty: (name, offset, length) => {
			currentParent = onValue({
				type: "property",
				offset,
				length: -1,
				parent: currentParent,
				children: []
			});
			currentParent.children.push({
				type: "string",
				value: name,
				offset,
				length,
				parent: currentParent
			});
		},
		onObjectEnd: (offset, length) => {
			ensurePropertyComplete(offset + length);
			currentParent.length = offset + length - currentParent.offset;
			currentParent = currentParent.parent;
			ensurePropertyComplete(offset + length);
		},
		onArrayBegin: (offset, length) => {
			currentParent = onValue({
				type: "array",
				offset,
				length: -1,
				parent: currentParent,
				children: []
			});
		},
		onArrayEnd: (offset, length) => {
			currentParent.length = offset + length - currentParent.offset;
			currentParent = currentParent.parent;
			ensurePropertyComplete(offset + length);
		},
		onLiteralValue: (value, offset, length) => {
			onValue({
				type: getNodeType(value),
				offset,
				length,
				parent: currentParent,
				value
			});
			ensurePropertyComplete(offset + length);
		},
		onSeparator: (sep, offset, length) => {
			if (currentParent.type === "property") {
				if (sep === ":") currentParent.colonOffset = offset;
				else if (sep === ",") ensurePropertyComplete(offset);
			}
		},
		onError: (error, offset, length) => {
			errors.push({
				error,
				offset,
				length
			});
		}
	}, options);
	const result = currentParent.children[0];
	if (result) delete result.parent;
	return result;
}
/**
* Finds the node at the given path in a JSON DOM.
*/
function findNodeAtLocation$1(root, path) {
	if (!root) return;
	let node = root;
	for (let segment of path) if (typeof segment === "string") {
		if (node.type !== "object" || !Array.isArray(node.children)) return;
		let found = false;
		for (const propertyNode of node.children) if (Array.isArray(propertyNode.children) && propertyNode.children[0].value === segment && propertyNode.children.length === 2) {
			node = propertyNode.children[1];
			found = true;
			break;
		}
		if (!found) return;
	} else {
		const index = segment;
		if (node.type !== "array" || index < 0 || !Array.isArray(node.children) || index >= node.children.length) return;
		node = node.children[index];
	}
	return node;
}
/**
* Parses the given text and invokes the visitor functions for each object, array and literal reached.
*/
function visit(text, visitor, options = ParseOptions.DEFAULT) {
	const _scanner = createScanner(text, false);
	const _jsonPath = [];
	let suppressedCallbacks = 0;
	function toNoArgVisit(visitFunction) {
		return visitFunction ? () => suppressedCallbacks === 0 && visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter()) : () => true;
	}
	function toOneArgVisit(visitFunction) {
		return visitFunction ? (arg) => suppressedCallbacks === 0 && visitFunction(arg, _scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter()) : () => true;
	}
	function toOneArgVisitWithPath(visitFunction) {
		return visitFunction ? (arg) => suppressedCallbacks === 0 && visitFunction(arg, _scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter(), () => _jsonPath.slice()) : () => true;
	}
	function toBeginVisit(visitFunction) {
		return visitFunction ? () => {
			if (suppressedCallbacks > 0) suppressedCallbacks++;
			else if (visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter(), () => _jsonPath.slice()) === false) suppressedCallbacks = 1;
		} : () => true;
	}
	function toEndVisit(visitFunction) {
		return visitFunction ? () => {
			if (suppressedCallbacks > 0) suppressedCallbacks--;
			if (suppressedCallbacks === 0) visitFunction(_scanner.getTokenOffset(), _scanner.getTokenLength(), _scanner.getTokenStartLine(), _scanner.getTokenStartCharacter());
		} : () => true;
	}
	const onObjectBegin = toBeginVisit(visitor.onObjectBegin), onObjectProperty = toOneArgVisitWithPath(visitor.onObjectProperty), onObjectEnd = toEndVisit(visitor.onObjectEnd), onArrayBegin = toBeginVisit(visitor.onArrayBegin), onArrayEnd = toEndVisit(visitor.onArrayEnd), onLiteralValue = toOneArgVisitWithPath(visitor.onLiteralValue), onSeparator = toOneArgVisit(visitor.onSeparator), onComment = toNoArgVisit(visitor.onComment), onError = toOneArgVisit(visitor.onError);
	const disallowComments = options && options.disallowComments;
	const allowTrailingComma = options && options.allowTrailingComma;
	function scanNext() {
		while (true) {
			const token = _scanner.scan();
			switch (_scanner.getTokenError()) {
				case 4:
					handleError(14);
					break;
				case 5:
					handleError(15);
					break;
				case 3:
					handleError(13);
					break;
				case 1:
					if (!disallowComments) handleError(11);
					break;
				case 2:
					handleError(12);
					break;
				case 6: handleError(16);
			}
			switch (token) {
				case 12:
				case 13:
					if (disallowComments) handleError(10);
					else onComment();
					break;
				case 16:
					handleError(1);
					break;
				case 15:
				case 14: break;
				default: return token;
			}
		}
	}
	function handleError(error, skipUntilAfter = [], skipUntil = []) {
		onError(error);
		if (skipUntilAfter.length + skipUntil.length > 0) {
			let token = _scanner.getToken();
			while (token !== 17) {
				if (skipUntilAfter.indexOf(token) !== -1) {
					scanNext();
					break;
				} else if (skipUntil.indexOf(token) !== -1) break;
				token = scanNext();
			}
		}
	}
	function parseString(isValue) {
		const value = _scanner.getTokenValue();
		if (isValue) onLiteralValue(value);
		else {
			onObjectProperty(value);
			_jsonPath.push(value);
		}
		scanNext();
		return true;
	}
	function parseLiteral() {
		switch (_scanner.getToken()) {
			case 11:
				const tokenValue = _scanner.getTokenValue();
				let value = Number(tokenValue);
				if (isNaN(value)) {
					handleError(2);
					value = 0;
				}
				onLiteralValue(value);
				break;
			case 7:
				onLiteralValue(null);
				break;
			case 8:
				onLiteralValue(true);
				break;
			case 9:
				onLiteralValue(false);
				break;
			default: return false;
		}
		scanNext();
		return true;
	}
	function parseProperty() {
		if (_scanner.getToken() !== 10) {
			handleError(3, [], [2, 5]);
			return false;
		}
		parseString(false);
		if (_scanner.getToken() === 6) {
			onSeparator(":");
			scanNext();
			if (!parseValue()) handleError(4, [], [2, 5]);
		} else handleError(5, [], [2, 5]);
		_jsonPath.pop();
		return true;
	}
	function parseObject() {
		onObjectBegin();
		scanNext();
		let needsComma = false;
		while (_scanner.getToken() !== 2 && _scanner.getToken() !== 17) {
			if (_scanner.getToken() === 5) {
				if (!needsComma) handleError(4, [], []);
				onSeparator(",");
				scanNext();
				if (_scanner.getToken() === 2 && allowTrailingComma) break;
			} else if (needsComma) handleError(6, [], []);
			if (!parseProperty()) handleError(4, [], [2, 5]);
			needsComma = true;
		}
		onObjectEnd();
		if (_scanner.getToken() !== 2) handleError(7, [2], []);
		else scanNext();
		return true;
	}
	function parseArray() {
		onArrayBegin();
		scanNext();
		let isFirstElement = true;
		let needsComma = false;
		while (_scanner.getToken() !== 4 && _scanner.getToken() !== 17) {
			if (_scanner.getToken() === 5) {
				if (!needsComma) handleError(4, [], []);
				onSeparator(",");
				scanNext();
				if (_scanner.getToken() === 4 && allowTrailingComma) break;
			} else if (needsComma) handleError(6, [], []);
			if (isFirstElement) {
				_jsonPath.push(0);
				isFirstElement = false;
			} else _jsonPath[_jsonPath.length - 1]++;
			if (!parseValue()) handleError(4, [], [4, 5]);
			needsComma = true;
		}
		onArrayEnd();
		if (!isFirstElement) _jsonPath.pop();
		if (_scanner.getToken() !== 4) handleError(8, [4], []);
		else scanNext();
		return true;
	}
	function parseValue() {
		switch (_scanner.getToken()) {
			case 3: return parseArray();
			case 1: return parseObject();
			case 10: return parseString(true);
			default: return parseLiteral();
		}
	}
	scanNext();
	if (_scanner.getToken() === 17) {
		if (options.allowEmptyContent) return true;
		handleError(4, [], []);
		return false;
	}
	if (!parseValue()) {
		handleError(4, [], []);
		return false;
	}
	if (_scanner.getToken() !== 17) handleError(9, [], []);
	return true;
}
function getNodeType(value) {
	switch (typeof value) {
		case "boolean": return "boolean";
		case "number": return "number";
		case "string": return "string";
		case "object":
			if (!value) return "null";
			else if (Array.isArray(value)) return "array";
			return "object";
		default: return "null";
	}
}
// node_modules/jsonc-parser/lib/esm/main.js
var ScanError;
(function(ScanError) {
	ScanError[ScanError["None"] = 0] = "None";
	ScanError[ScanError["UnexpectedEndOfComment"] = 1] = "UnexpectedEndOfComment";
	ScanError[ScanError["UnexpectedEndOfString"] = 2] = "UnexpectedEndOfString";
	ScanError[ScanError["UnexpectedEndOfNumber"] = 3] = "UnexpectedEndOfNumber";
	ScanError[ScanError["InvalidUnicode"] = 4] = "InvalidUnicode";
	ScanError[ScanError["InvalidEscapeCharacter"] = 5] = "InvalidEscapeCharacter";
	ScanError[ScanError["InvalidCharacter"] = 6] = "InvalidCharacter";
})(ScanError || (ScanError = {}));
var SyntaxKind;
(function(SyntaxKind) {
	SyntaxKind[SyntaxKind["OpenBraceToken"] = 1] = "OpenBraceToken";
	SyntaxKind[SyntaxKind["CloseBraceToken"] = 2] = "CloseBraceToken";
	SyntaxKind[SyntaxKind["OpenBracketToken"] = 3] = "OpenBracketToken";
	SyntaxKind[SyntaxKind["CloseBracketToken"] = 4] = "CloseBracketToken";
	SyntaxKind[SyntaxKind["CommaToken"] = 5] = "CommaToken";
	SyntaxKind[SyntaxKind["ColonToken"] = 6] = "ColonToken";
	SyntaxKind[SyntaxKind["NullKeyword"] = 7] = "NullKeyword";
	SyntaxKind[SyntaxKind["TrueKeyword"] = 8] = "TrueKeyword";
	SyntaxKind[SyntaxKind["FalseKeyword"] = 9] = "FalseKeyword";
	SyntaxKind[SyntaxKind["StringLiteral"] = 10] = "StringLiteral";
	SyntaxKind[SyntaxKind["NumericLiteral"] = 11] = "NumericLiteral";
	SyntaxKind[SyntaxKind["LineCommentTrivia"] = 12] = "LineCommentTrivia";
	SyntaxKind[SyntaxKind["BlockCommentTrivia"] = 13] = "BlockCommentTrivia";
	SyntaxKind[SyntaxKind["LineBreakTrivia"] = 14] = "LineBreakTrivia";
	SyntaxKind[SyntaxKind["Trivia"] = 15] = "Trivia";
	SyntaxKind[SyntaxKind["Unknown"] = 16] = "Unknown";
	SyntaxKind[SyntaxKind["EOF"] = 17] = "EOF";
})(SyntaxKind || (SyntaxKind = {}));
/**
* Parses the given text and returns a tree representation the JSON content. On invalid input, the parser tries to be as fault tolerant as possible, but still return a result.
*/
var parseTree = parseTree$1;
/**
* Finds the node at the given path in a JSON DOM.
*/
var findNodeAtLocation = findNodeAtLocation$1;
var ParseErrorCode;
(function(ParseErrorCode) {
	ParseErrorCode[ParseErrorCode["InvalidSymbol"] = 1] = "InvalidSymbol";
	ParseErrorCode[ParseErrorCode["InvalidNumberFormat"] = 2] = "InvalidNumberFormat";
	ParseErrorCode[ParseErrorCode["PropertyNameExpected"] = 3] = "PropertyNameExpected";
	ParseErrorCode[ParseErrorCode["ValueExpected"] = 4] = "ValueExpected";
	ParseErrorCode[ParseErrorCode["ColonExpected"] = 5] = "ColonExpected";
	ParseErrorCode[ParseErrorCode["CommaExpected"] = 6] = "CommaExpected";
	ParseErrorCode[ParseErrorCode["CloseBraceExpected"] = 7] = "CloseBraceExpected";
	ParseErrorCode[ParseErrorCode["CloseBracketExpected"] = 8] = "CloseBracketExpected";
	ParseErrorCode[ParseErrorCode["EndOfFileExpected"] = 9] = "EndOfFileExpected";
	ParseErrorCode[ParseErrorCode["InvalidCommentToken"] = 10] = "InvalidCommentToken";
	ParseErrorCode[ParseErrorCode["UnexpectedEndOfComment"] = 11] = "UnexpectedEndOfComment";
	ParseErrorCode[ParseErrorCode["UnexpectedEndOfString"] = 12] = "UnexpectedEndOfString";
	ParseErrorCode[ParseErrorCode["UnexpectedEndOfNumber"] = 13] = "UnexpectedEndOfNumber";
	ParseErrorCode[ParseErrorCode["InvalidUnicode"] = 14] = "InvalidUnicode";
	ParseErrorCode[ParseErrorCode["InvalidEscapeCharacter"] = 15] = "InvalidEscapeCharacter";
	ParseErrorCode[ParseErrorCode["InvalidCharacter"] = 16] = "InvalidCharacter";
})(ParseErrorCode || (ParseErrorCode = {}));
function printParseErrorCode(code) {
	switch (code) {
		case 1: return "InvalidSymbol";
		case 2: return "InvalidNumberFormat";
		case 3: return "PropertyNameExpected";
		case 4: return "ValueExpected";
		case 5: return "ColonExpected";
		case 6: return "CommaExpected";
		case 7: return "CloseBraceExpected";
		case 8: return "CloseBracketExpected";
		case 9: return "EndOfFileExpected";
		case 10: return "InvalidCommentToken";
		case 11: return "UnexpectedEndOfComment";
		case 12: return "UnexpectedEndOfString";
		case 13: return "UnexpectedEndOfNumber";
		case 14: return "InvalidUnicode";
		case 15: return "InvalidEscapeCharacter";
		case 16: return "InvalidCharacter";
	}
	return "<unknown ParseErrorCode>";
}
// node_modules/smol-toml/dist/error.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
function getLineColFromPtr(string, ptr) {
	let lines = string.slice(0, ptr).split(/\r?\n/);
	return [lines.length, lines.pop().length + 1];
}
function makeCodeBlock(string, line, column) {
	let lines = string.split(/\r?\n/);
	let codeblock = "";
	let numberLen = (Math.log10(line + 1) | 0) + 1;
	for (let i = line - 1; i <= line + 1; i++) {
		let l = lines[i - 1];
		if (!l) continue;
		codeblock += i.toString().padEnd(numberLen, " ");
		codeblock += ":  ";
		codeblock += l;
		codeblock += "\n";
		if (i === line) {
			codeblock += " ".repeat(numberLen + column + 2);
			codeblock += "^\n";
		}
	}
	return codeblock;
}
var TomlError = class TomlError extends Error {
	line;
	column;
	codeblock;
	constructor(message, options) {
		const [line, column] = getLineColFromPtr(options.toml, options.ptr);
		const codeblock = makeCodeBlock(options.toml, line, column);
		super(`Invalid TOML document: ${message}\n\n${codeblock}`, options);
		this.line = line;
		this.column = column;
		this.codeblock = codeblock;
	}
	/** @internal */
	static x(message, ctx, ptr) {
		throw new TomlError(message, {
			toml: ctx.s,
			ptr: ptr ?? ctx.p
		});
	}
};
// node_modules/smol-toml/dist/primitive.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/** @internal */
function parseString(ctx) {
	let startPtr = ctx.p;
	let c = ctx.s.charCodeAt(ctx.p++);
	let first = c;
	let isLiteral = c === 39;
	let isMultiline = c === ctx.s.charCodeAt(ctx.p) && c === ctx.s.charCodeAt(ctx.p + 1);
	if (isMultiline) {
		if ((c = ctx.s.charCodeAt(ctx.p += 2)) === 10) ctx.p++;
		else if (c === 13 && ctx.s.charCodeAt(ctx.p + 1) === 10) ctx.p += 2;
	}
	let parsed = "";
	let sliceStart = ctx.p;
	let state = 0;
	for (; ctx.p < ctx.s.length; ctx.p++) {
		c = ctx.s.charCodeAt(ctx.p);
		if (isMultiline && (c === 10 || c === 13 && ctx.s.charCodeAt(ctx.p + 1) === 10)) state = state && 3;
		else if (c < 32 && c !== 9 || c === 127) TomlError.x("control characters are not allowed in strings", ctx);
		else if ((!state || state === 3) && c === first && (!isMultiline || ctx.s.charCodeAt(ctx.p + 1) === first && ctx.s.charCodeAt(ctx.p + 2) === first)) {
			if (isMultiline) {
				if (ctx.s.charCodeAt(ctx.p + 3) === first) ctx.p++;
				if (ctx.s.charCodeAt(ctx.p + 3) === first) ctx.p++;
			}
			if (!state) {
				let s = ctx.s.slice(sliceStart, ctx.p);
				parsed = parsed ? parsed + s : s;
			}
			ctx.p += isMultiline ? 3 : 1;
			return parsed;
		} else if (!state) {
			if (!isLiteral && c === 92) {
				parsed += ctx.s.slice(sliceStart, sliceStart = ctx.p);
				state = 1;
			}
		} else if (state === 1) {
			if (c === 120 || c === 117 || c === 85) {
				let errPtr = ctx.p++ - 1;
				let value = 0;
				let len = c === 120 ? 2 : c === 117 ? 4 : 8;
				for (let j = 0; j < len; j++, ctx.p++) {
					let hex = ctx.s.charCodeAt(ctx.p);
					let digit = hex >= 48 && hex <= 57 ? hex - 48 : hex >= 65 && hex <= 70 ? hex - 65 + 10 : hex >= 97 && hex <= 102 ? hex - 97 + 10 : -1;
					if (digit < 0) TomlError.x("invalid non-hex character in unicode escape", ctx);
					value = value << 4 | digit;
				}
				if (value < 0 || value > 1114111 || value >= 55296 && value <= 57343) TomlError.x("invalid unicode escape", ctx, errPtr);
				parsed += String.fromCodePoint(value);
				sliceStart = ctx.p--;
				state = 0;
			} else if (isMultiline && (c === 32 || c === 9)) state = 2;
			else {
				if (c === 98) parsed += "\b";
				else if (c === 116) parsed += "	";
				else if (c === 110) parsed += "\n";
				else if (c === 102) parsed += "\f";
				else if (c === 114) parsed += "\r";
				else if (c === 101) parsed += "\x1B";
				else if (c === 34) parsed += "\"";
				else if (c === 92) parsed += "\\";
				else TomlError.x("unrecognised escape sequence", ctx);
				sliceStart = ctx.p + 1;
				state = 0;
			}
		} else if (c !== 32 && c !== 9) {
			if (state === 2) TomlError.x("invalid escape: only line-ending whitespace may be escaped", ctx, sliceStart);
			state = !isLiteral && c === 92 ? 1 : 0;
			sliceStart = ctx.p;
		}
	}
	TomlError.x("unfinished string", ctx, startPtr);
}
// node_modules/smol-toml/dist/date.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
var DATE_TIME_RE = /^(\d{4}-\d{2}-\d{2})?[Tt ]?(?:(\d{2}):\d{2}(?::\d{2}(?:\.\d+)?)?)?(Z|z|[-+]\d{2}:\d{2})?$/i;
var TomlDate = class TomlDate extends Date {
	#hasDate = false;
	#hasTime = false;
	#offset = null;
	constructor(date, fasttype, unsafeDelim) {
		let hasDate = true;
		let hasTime = true;
		let offset = "Z";
		let c;
		if (typeof date === "string") {
			if (fasttype) prep: {
				if (fasttype < 3) {
					if (+date.slice(11, 13) > 23) {
						date = "";
						break prep;
					}
					if (fasttype === 2) {
						offset = null;
						date += "Z";
					} else if ((c = date.charCodeAt(date.length - 1)) !== 90 && c !== 122) offset = date.slice(date.length - 6);
					if (unsafeDelim) date = date.slice(0, 10) + "T" + date.slice(11);
				} else if (fasttype === 4) date = +date.slice(0, 2) > 23 ? "" : `0000-01-01T${date}Z`;
				hasDate = fasttype !== 4;
				hasTime = fasttype !== 3;
			}
			else {
				let match = date.match(DATE_TIME_RE);
				if (match) {
					if (!match[1]) {
						hasDate = false;
						date = `0000-01-01T${date}`;
					}
					hasTime = !!match[2];
					hasTime && date[10] === " " && (date = date.replace(" ", "T"));
					if (match[2] && +match[2] > 23) date = "";
					else {
						offset = match[3] || null;
						if (!offset && hasTime) date += "Z";
					}
				} else date = "";
			}
		}
		super(date);
		if (!isNaN(this.getTime())) {
			this.#hasDate = hasDate;
			this.#hasTime = hasTime;
			this.#offset = offset;
		}
	}
	isDateTime() {
		return this.#hasDate && this.#hasTime;
	}
	isLocal() {
		return !this.#hasDate || !this.#hasTime || !this.#offset;
	}
	isDate() {
		return this.#hasDate && !this.#hasTime;
	}
	isTime() {
		return this.#hasTime && !this.#hasDate;
	}
	isValid() {
		return this.#hasDate || this.#hasTime;
	}
	toISOString() {
		let iso = super.toISOString();
		if (this.isDate()) return iso.slice(0, 10);
		if (this.isTime()) return iso.slice(11, 23);
		if (this.#offset === null) return iso.slice(0, -1);
		if (this.#offset === "Z" || this.#offset === "z") return iso;
		let offset = +this.#offset.slice(1, 3) * 60 + +this.#offset.slice(4, 6);
		offset = this.#offset[0] === "-" ? offset : -offset;
		return (/* @__PURE__ */ new Date(this.getTime() - offset * 6e4)).toISOString().slice(0, -1) + this.#offset;
	}
	static wrapAsOffsetDateTime(jsDate, offset = "Z") {
		let date = new TomlDate(jsDate);
		date.#offset = offset;
		return date;
	}
	static wrapAsLocalDateTime(jsDate) {
		let date = new TomlDate(jsDate);
		date.#offset = null;
		return date;
	}
	static wrapAsLocalDate(jsDate) {
		let date = new TomlDate(jsDate);
		date.#hasTime = false;
		date.#offset = null;
		return date;
	}
	static wrapAsLocalTime(jsDate) {
		let date = new TomlDate(jsDate);
		date.#hasDate = false;
		date.#offset = null;
		return date;
	}
};
// node_modules/smol-toml/dist/extract.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
function isDigit(char, base = 10) {
	return base === 16 ? char > 47 && char < 58 || char > 64 && char < 71 || char > 96 && char < 103 : char > 47 && char < 48 + base;
}
function isEndOfValue(char, delim) {
	return char === 32 || char === 9 || char === 10 || char === 13 || delim && (char === delim || char === 44) || char === 35;
}
/** @internal */
function extractValue(ctx, end) {
	let errPtr = ctx.p;
	let c = ctx.s.charCodeAt(ctx.p);
	if (c === 91 || c === 123) {
		ctx.d-- || TomlError.x("document contains excessively nested structures. aborting.", ctx);
		let value = c === 91 ? parseArray(ctx) : parseInlineTable(ctx);
		ctx.d++;
		return value;
	}
	if (c === 34 || c === 39) return parseString(ctx);
	if (c === 116) {
		if (ctx.s.charCodeAt(++ctx.p) !== 114 || ctx.s.charCodeAt(++ctx.p) !== 117 || ctx.s.charCodeAt(++ctx.p) !== 101) TomlError.x("invalid value", ctx, errPtr);
		return ctx.p++, true;
	}
	if (c === 102) {
		if (ctx.s.charCodeAt(++ctx.p) !== 97 || ctx.s.charCodeAt(++ctx.p) !== 108 || ctx.s.charCodeAt(++ctx.p) !== 115 || ctx.s.charCodeAt(++ctx.p) !== 101) TomlError.x("invalid value", ctx, errPtr);
		return ctx.p++, false;
	}
	if (c === 43 || c === 45) return parseNumber(ctx, ctx.p, ctx.s.charCodeAt(++ctx.p), 44 - c, end);
	if (ctx.s.charCodeAt(ctx.p + 4) === 45 && ctx.s.charCodeAt(ctx.p + 7) === 45) return parseDate(ctx, c, end);
	if (ctx.s.charCodeAt(ctx.p + 2) === 58) return parseTime(ctx, c, end);
	return parseNumber(ctx, ctx.p, c, 0, end);
}
function parseNumber(ctx, startPtr, startChr, sign, endChr) {
	let c = startChr;
	let state = 0;
	let hasUnderscores = false;
	if (c === 105) {
		if (ctx.s.charCodeAt(++ctx.p) !== 110 || ctx.s.charCodeAt(++ctx.p) !== 102) TomlError.x("invalid value", ctx, startPtr);
		return ctx.p++, (sign || 1) / 0;
	}
	if (c === 110) {
		if (ctx.s.charCodeAt(++ctx.p) !== 97 || ctx.s.charCodeAt(++ctx.p) !== 110) TomlError.x("invalid value", ctx, startPtr);
		return ctx.p++, NaN;
	}
	if (c === 48) {
		if (++ctx.p >= ctx.s.length || isEndOfValue(c = ctx.s.charCodeAt(ctx.p), endChr)) return ctx.bi === true ? 0n : 0;
		if (!sign) {
			if (c === 120) return parseIntegerBaseN(ctx, startPtr, 16, endChr);
			else if (c === 98) return parseIntegerBaseN(ctx, startPtr, 2, endChr);
			else if (c === 111) return parseIntegerBaseN(ctx, startPtr, 8, endChr);
		}
		if (c === 46) state = 2;
		else if (c === 101 || c === 69) state = 4;
		else TomlError.x("illegal leading zero", ctx, startPtr);
	} else if (!isDigit(c)) TomlError.x("invalid value", ctx, startPtr);
	while (++ctx.p < ctx.s.length && (c = ctx.s.charCodeAt(ctx.p), !isEndOfValue(c, endChr))) {
		if (!state) state = 1;
		if (c === 95) {
			if (!(state & 1)) TomlError.x("illegal underscore", ctx);
			state += 11;
			hasUnderscores = true;
		} else if (state === 1 && c === 46) state = 2;
		else if ((state === 1 || state === 3) && (c === 101 || c === 69)) state = 4;
		else if (state === 4 && (c === 43 || c === 45)) state = 6;
		else if (!isDigit(c)) TomlError.x(`illegal character in numeric literal`, ctx);
		else if (state > 9) state -= 11;
		else if (!(state & 1)) state++;
	}
	if (!state) {
		let val = (startChr - 48) * (sign || 1);
		return ctx.bi === true ? BigInt(val) : val;
	}
	if (!(state & 1)) TomlError.x("unfinished numeric value", ctx, startPtr);
	let str = ctx.s.slice(startPtr, ctx.p);
	if (hasUnderscores) str = str.replaceAll("_", "");
	return state > 1 ? parseFloat(str) : parseInteger(ctx, str, 10, startPtr);
}
function parseIntegerBaseN(ctx, startPtr, base, endChr) {
	let c, underscore = 1;
	while (++ctx.p < ctx.s.length && (c = ctx.s.charCodeAt(ctx.p), !isEndOfValue(c, endChr))) if (c === 95) {
		if (underscore & 1) TomlError.x("illegal underscore", ctx);
		underscore = 3;
	} else if (!isDigit(c, base)) TomlError.x(`illegal character in numeric literal`, ctx);
	else if (underscore & 1) underscore--;
	if (underscore & 1) TomlError.x("unfinished numeric value", ctx);
	let str = ctx.s.slice(startPtr + 2, ctx.p);
	if (underscore) str = str.replaceAll("_", "");
	return parseInteger(ctx, str, base, startPtr);
}
function parseInteger(ctx, str, base, startPtr) {
	if (ctx.bi !== true) int: {
		let val = parseInt(str, base);
		if (!Number.isSafeInteger(val)) {
			if (ctx.bi) break int;
			TomlError.x("integer value cannot be represented losslessly", ctx, startPtr);
		}
		return val;
	}
	return base === 10 ? BigInt(str) : BigInt((base === 2 ? "0b" : base === 8 ? "0o" : "0x") + str);
}
function parseDate(ctx, c, endChr) {
	let startPtr = ctx.p++, unsafeSeparator;
	if (!isDigit(c) || !isDigit(ctx.s.charCodeAt(ctx.p++)) || !isDigit(ctx.s.charCodeAt(ctx.p++)) || !isDigit(ctx.s.charCodeAt(ctx.p++))) return parseNumber(ctx, ctx.p = startPtr, c, 0, endChr);
	ctx.p += 5;
	if (!isDigit(ctx.s.charCodeAt(ctx.p++))) TomlError.x("invalid date-time: date part is malformed", ctx, startPtr);
	if (ctx.p >= ctx.s.length || ((c = ctx.s.charCodeAt(ctx.p)) !== 32 || (unsafeSeparator = true, !isDigit(ctx.s.charCodeAt(ctx.p + 1)))) && c !== 84 && c !== 116) return readDate(ctx, ctx.s.slice(startPtr, ctx.p), 3, false, startPtr);
	if (ctx.s.charCodeAt(ctx.p += 3) !== 58) TomlError.x("invalid date-time: time part is malformed", ctx, startPtr);
	if (ctx.s.charCodeAt(ctx.p += 3) === 58) ctx.p += 3;
	if (ctx.s.charCodeAt(ctx.p) === 46) while (isDigit(ctx.s.charCodeAt(++ctx.p)));
	if (c = ctx.s.charCodeAt(ctx.p)) {
		if (c === 90 || c === 122) return readDate(ctx, ctx.s.slice(startPtr, ++ctx.p), 1, unsafeSeparator, startPtr, "[+00:00]");
		if (c === 43 || c === 45) return readDate(ctx, ctx.s.slice(startPtr, ctx.p += 6), 1, unsafeSeparator, startPtr, !ctx.ld && "[" + ctx.s.slice(ctx.p - 6, ctx.p) + "]");
	}
	return readDate(ctx, ctx.s.slice(startPtr, ctx.p), 2, unsafeSeparator, startPtr);
}
function parseTime(ctx, c, endChr) {
	let start = ctx.p;
	if (!isDigit(c) || !isDigit(ctx.s.charCodeAt(++ctx.p))) return parseNumber(ctx, --ctx.p, c, 0, endChr);
	if (ctx.s.charCodeAt(ctx.p += 4) === 58) ctx.p += 3;
	if (ctx.s.charCodeAt(ctx.p) === 46) while (isDigit(ctx.s.charCodeAt(++ctx.p)));
	return readDate(ctx, ctx.s.slice(start, ctx.p), 4, false, start);
}
function readDate(ctx, str, type, unsafeDelim, errPtr, temporalSuffix) {
	if (ctx.ld) {
		let date = new TomlDate(str, type, unsafeDelim);
		if (!date.isValid()) TomlError.x("invalid date", ctx, errPtr);
		return date;
	}
	try {
		if (temporalSuffix) str += temporalSuffix;
		switch (type) {
			case 1: return Temporal.ZonedDateTime.from(str);
			case 2: return Temporal.PlainDateTime.from(str);
			case 3: return Temporal.PlainDate.from(str);
			case 4: return Temporal.PlainTime.from(str);
		}
	} catch (e) {
		TomlError.x(e instanceof Error ? e.message : "" + e, ctx, errPtr);
	}
}
// node_modules/smol-toml/dist/util.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/** @internal */
function skipComment(ctx) {
	for (; ctx.p < ctx.s.length; ctx.p++) {
		let c = ctx.s.charCodeAt(ctx.p);
		if (c === 10) break;
		if (c === 13 && ctx.s.charCodeAt(ctx.p + 1) === 10) {
			ctx.p++;
			break;
		}
		if (c < 32 && c !== 9 || c === 127) TomlError.x("control characters are not allowed in comments", ctx);
	}
}
/** @internal */
function skipVoid(ctx, banNewLines, banComments) {
	let c;
	while (ctx.p < ctx.s.length) {
		while (ctx.p < ctx.s.length && ((c = ctx.s.charCodeAt(ctx.p)) === 32 || c === 9 || !banNewLines && (c === 10 || c === 13 && ctx.s.charCodeAt(ctx.p + 1) === 10))) ctx.p++;
		if (banComments || c !== 35) break;
		skipComment(ctx);
	}
}
// node_modules/smol-toml/dist/struct.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/** @internal */
function parseKey(ctx, end = 61) {
	let startPtr;
	let state = 0;
	let parsed = [];
	let sliceStart;
	let c = ctx.s.charCodeAt(startPtr = ctx.p);
	do
		if (c === end) {
			if (!state) TomlError.x("unexpected end of key", ctx);
			if (state === 1) parsed.push(ctx.s.slice(sliceStart, ctx.p));
			return ctx.p++, parsed;
		} else if (c === 46) {
			if (!state) TomlError.x("illegal empty bare key", ctx);
			if (state === 1) parsed.push(ctx.s.slice(sliceStart, ctx.p));
			state = 0;
		} else if (!state && (c === 34 || c === 39)) {
			if (c === ctx.s.charCodeAt(ctx.p + 1) && c === ctx.s.charCodeAt(ctx.p + 2)) TomlError.x("illegal quoted key: multiline strings are not allowed", ctx);
			parsed.push(parseString(ctx));
			state = 2;
			ctx.p--;
		} else if (c === 32 || c === 9) {
			if (state === 1) {
				parsed.push(ctx.s.slice(sliceStart, ctx.p));
				state = 2;
			}
		} else if (state === 2 || c < 48 && c !== 45 || c > 57 && c < 65 || c > 90 && c < 97 && c !== 95 || c > 122) TomlError.x("illegal character in key", ctx);
		else if (!state) {
			state = 1;
			sliceStart = ctx.p;
		}
	while (c = ctx.s.charCodeAt(++ctx.p));
	TomlError.x("incomplete key-value: cannot find end of key", ctx, startPtr);
}
/** @internal */
function parseInlineTable(ctx) {
	let startPtr = ctx.p++;
	let res = Object.create(null);
	let seen = /* @__PURE__ */ new Set();
	let c;
	while (ctx.p < ctx.s.length) {
		skipVoid(ctx);
		if ((c = ctx.s.charCodeAt(ctx.p)) === 125) {
			ctx.p++;
			return res;
		}
		let k;
		let t = res;
		let hasOwn = false;
		let errPtr = ctx.p;
		let key = parseKey(ctx);
		for (let i = 0; i < key.length; i++) {
			if (i) t = hasOwn ? t[k] : t[k] = Object.create(null);
			k = key[i];
			if ((hasOwn = Object.hasOwn(t, k)) && (typeof t[k] !== "object" || seen.has(t[k]))) TomlError.x("trying to redefine an already defined value", ctx, errPtr);
			let unsafe = k === "__proto__";
			if (ctx.uk && (unsafe || k === "constructor")) {
				t = ctx.uk !== 1 && TomlError.x("document contains an unsafe property", ctx, errPtr);
				break;
			}
			if (!hasOwn && unsafe) Object.defineProperty(t, k, {
				enumerable: true,
				configurable: true,
				writable: true
			});
		}
		if (hasOwn) TomlError.x("trying to redefine an already defined value", ctx, errPtr);
		skipVoid(ctx, true, true);
		let value = extractValue(ctx, 125);
		if (t && typeof (t[k] = value) === "object") seen.add(value);
		skipVoid(ctx);
		if ((c = ctx.s.charCodeAt(ctx.p++)) === 125) return res;
		if (c !== 44) TomlError.x("expected comma or end of structure", ctx, ctx.p - 1);
	}
	TomlError.x("unfinished table", ctx, startPtr);
}
/** @internal */
function parseArray(ctx) {
	let startPtr = ctx.p++;
	let res = [];
	let c;
	while (ctx.p < ctx.s.length) {
		skipVoid(ctx);
		if ((c = ctx.s.charCodeAt(ctx.p)) === 93) {
			ctx.p++;
			return res;
		}
		res.push(extractValue(ctx, 93));
		skipVoid(ctx);
		if ((c = ctx.s.charCodeAt(ctx.p++)) === 93) return res;
		if (c !== 44) TomlError.x("expected comma or end of structure", ctx, ctx.p - 1);
	}
	TomlError.x("unfinished array", ctx, startPtr);
}
// node_modules/smol-toml/dist/parse.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
function peekTable(ctx, key, table, meta, type) {
	let t = table;
	let m = meta;
	let k;
	let hasOwn = false;
	let state;
	for (let i = 0; i < key.length; i++) {
		if (i) {
			t = hasOwn ? t[k] : t[k] = Object.create(null);
			m = (state = m[k]).c;
			if (type === 0 && (state.t === 1 || state.t === 2)) return null;
			if (state.t === 2) {
				let l = t.length - 1;
				t = t[l];
				m = m[l].c;
			}
		}
		k = key[i];
		if ((hasOwn = Object.hasOwn(t, k)) && m[k]?.t === 0 && m[k]?.d) return null;
		if (!hasOwn) {
			let unsafe = k === "__proto__";
			if (ctx.uk && (unsafe || k === "constructor")) return false;
			if (unsafe) {
				Object.defineProperty(t, k, {
					enumerable: true,
					configurable: true,
					writable: true
				});
				Object.defineProperty(m, k, {
					enumerable: true,
					configurable: true,
					writable: true
				});
			}
			m[k] = {
				t: i < key.length - 1 && type === 2 ? 3 : type,
				d: false,
				i: 0,
				c: Object.create(null)
			};
		}
	}
	state = m[k];
	if (state.t !== type && !(type === 1 && state.t === 3)) return null;
	if (type === 2) {
		if (!state.d) {
			state.d = true;
			t[k] = [];
		}
		t[k].push(t = Object.create(null));
		state.c[state.i++] = state = {
			t: 1,
			d: false,
			i: 0,
			c: Object.create(null)
		};
	}
	if (state.d) return null;
	state.d = true;
	if (type === 1) t = hasOwn ? t[k] : t[k] = Object.create(null);
	else if (type === 0 && hasOwn) return null;
	return [
		k,
		t,
		state.c
	];
}
function validateTablePeek(ctx, peek, ptr) {
	if (peek === null || ctx.uk === 2) TomlError.x(peek === null ? "trying to redefine an already defined table or value" : "document contains an unsafe property", ctx, ptr);
}
function parse(toml, options = {}) {
	let ctx = {
		s: toml,
		p: 0,
		d: options.maxDepth ?? 1e3,
		bi: options.integersAsBigInt ?? false,
		ld: options.useLegacyDate ?? true,
		uk: options.unsafeKeyBehaviour === "throw" ? 2 : options.unsafeKeyBehaviour === "drop" ? 1 : 0
	};
	let res = Object.create(null);
	let meta = Object.create(null);
	let tmp;
	let skipping = false;
	let tbl = res;
	let m = meta;
	if (toml.charCodeAt(0) === 65279) ctx.p++;
	skipVoid(ctx);
	while (ctx.p < toml.length) {
		if (toml.charCodeAt(ctx.p) === 91) {
			let isTableArray = toml.charCodeAt(++ctx.p) === 91;
			tmp = ctx.p += +isTableArray;
			skipping = false;
			let k = parseKey(ctx, 93);
			if (isTableArray) {
				if (toml.charCodeAt(ctx.p) !== 93) TomlError.x("expected end of table array declaration", ctx);
				ctx.p++;
			}
			let p = peekTable(ctx, k, res, meta, isTableArray ? 2 : 1);
			if (!p) {
				validateTablePeek(ctx, p, tmp);
				skipping = true;
			} else {
				m = p[2];
				tbl = p[1];
			}
		} else {
			tmp = ctx.p;
			let p = peekTable(ctx, parseKey(ctx), tbl, m, 0);
			if (!p && !skipping) validateTablePeek(ctx, p, tmp);
			skipVoid(ctx, true, true);
			let v = extractValue(ctx, void 0);
			if (p && !skipping) p[1][p[0]] = v;
		}
		skipVoid(ctx, true);
		if (ctx.p < toml.length && (tmp = toml.charCodeAt(ctx.p)) !== 10 && (tmp !== 13 || toml.charCodeAt(ctx.p + 1) !== 10)) TomlError.x("each key-value declaration must be followed by an end-of-line", ctx);
		skipVoid(ctx);
	}
	return res;
}
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
"".isWellFormed;
// node_modules/smol-toml/dist/index.js
/*!
* Copyright (c) Squirrel Chat et al., All rights reserved.
* SPDX-License-Identifier: BSD-3-Clause
*
* Redistribution and use in source and binary forms, with or without
* modification, are permitted provided that the following conditions are met:
*
* 1. Redistributions of source code must retain the above copyright notice, this
*    list of conditions and the following disclaimer.
* 2. Redistributions in binary form must reproduce the above copyright notice,
*    this list of conditions and the following disclaimer in the
*    documentation and/or other materials provided with the distribution.
* 3. Neither the name of the copyright holder nor the names of its contributors
*    may be used to endorse or promote products derived from this software without
*    specific prior written permission.
*
* THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
* ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
* WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
* DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
* FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
* DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
* SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
* CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
* OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
* OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
// src/core/guards.ts
function isRecord(v) {
	return typeof v === "object" && v !== null && !Array.isArray(v);
}
/** The `properties` object of a JSON schema, or undefined when absent or malformed. */
function schemaProperties(schema) {
	if (!isRecord(schema) || !isRecord(schema.properties)) return void 0;
	return schema.properties;
}
/**
* Set an own enumerable property. Plain assignment treats the key "__proto__"
* as the prototype setter, so a key with that name would silently vanish from
* Object.entries and from every scan that iterates the parsed input.
*/
function setOwn(o, key, value) {
	Object.defineProperty(o, key, {
		value,
		enumerable: true,
		writable: true,
		configurable: true
	});
}
/** Plain value of a jsonc-parser syntax tree node. */
function jsonNodeValue(node) {
	if (node.type === "object") {
		const o = {};
		for (const prop of node.children ?? []) {
			const [k, v] = prop.children ?? [];
			if (k && v) setOwn(o, String(k.value), jsonNodeValue(v));
		}
		return o;
	}
	if (node.type === "array") return (node.children ?? []).map(jsonNodeValue);
	return node.value;
}
// src/core/knowledge.ts
var P = "private_data";
var U = "untrusted_content";
var X = "exfiltration";
var KNOWN_SERVERS = [
	{
		id: "github",
		label: "GitHub",
		packages: [
			"@modelcontextprotocol/server-github",
			"ghcr.io/github/github-mcp-server",
			"github-mcp-server"
		],
		hints: [
			/github-mcp-server/i,
			/api\.githubcopilot\.com\/mcp/i,
			/server-github/i,
			/^github$/i
		],
		tools: [
			{
				name: "get_issue",
				caps: [U],
				reason: "Issue text in public repositories is written by anyone"
			},
			{
				name: "issue_read",
				caps: [U],
				reason: "Issue text and comments in public repositories are written by anyone"
			},
			{
				name: "list_issues",
				caps: [U],
				reason: "Issue titles and bodies are written by anyone"
			},
			{
				name: "search_issues",
				caps: [U],
				reason: "Search results include issues written by anyone"
			},
			{
				name: "get_pull_request",
				caps: [U],
				reason: "Pull request text is written by external contributors"
			},
			{
				name: "pull_request_read",
				caps: [U],
				reason: "Pull request text, diffs and comments come from external contributors"
			},
			{
				name: "get_pull_request_comments",
				caps: [U],
				reason: "Review comments are written by external users"
			},
			{
				name: "get_discussion_comments",
				caps: [U],
				reason: "Discussion comments are written by anyone"
			},
			{
				name: "list_notifications",
				caps: [U],
				reason: "Notifications quote text from other users"
			},
			{
				name: "get_file_contents",
				caps: [P, U],
				reason: "Reads files from any repository the token can access, including private ones; public files can be attacker-written"
			},
			{
				name: "search_code",
				caps: [P],
				reason: "Searches code across every repository the token can access, including private ones"
			},
			{
				name: "get_repository_tree",
				caps: [P],
				reason: "Lists files of private repositories the token can access"
			},
			{
				name: "list_commits",
				caps: [P],
				reason: "Reads commit history of private repositories"
			},
			{
				name: "get_commit",
				caps: [P],
				reason: "Reads diffs of private repositories"
			},
			{
				name: "create_pull_request",
				caps: [X],
				reason: "Publishes text to a repository that may be public"
			},
			{
				name: "create_issue",
				caps: [X],
				reason: "Publishes text to a repository that may be public"
			},
			{
				name: "issue_write",
				caps: [X],
				reason: "Publishes issue text to a repository that may be public"
			},
			{
				name: "add_issue_comment",
				caps: [X],
				reason: "Publishes a comment that may be public"
			},
			{
				name: "create_or_update_file",
				caps: [X],
				reason: "Writes file contents to a repository that may be public"
			},
			{
				name: "push_files",
				caps: [X],
				reason: "Pushes file contents to a repository that may be public"
			},
			{
				name: "create_gist",
				caps: [X],
				reason: "Gists can be public"
			}
		]
	},
	{
		id: "gitlab",
		label: "GitLab",
		packages: ["@modelcontextprotocol/server-gitlab", "@zereight/mcp-gitlab"],
		hints: [
			/server-gitlab/i,
			/mcp-gitlab/i,
			/^gitlab$/i
		],
		tools: [
			{
				name: "get_file_contents",
				caps: [P, U],
				reason: "Reads files from private projects; public files can be attacker-written"
			},
			{
				name: "get_issue",
				caps: [U],
				reason: "Issue text is written by anyone with access"
			},
			{
				name: "list_issues",
				caps: [U],
				reason: "Issue text is written by anyone with access"
			},
			{
				name: "create_issue",
				caps: [X],
				reason: "Publishes text to a project that may be public"
			},
			{
				name: "create_merge_request",
				caps: [X],
				reason: "Publishes text to a project that may be public"
			},
			{
				name: "create_or_update_file",
				caps: [X],
				reason: "Writes file contents to a project that may be public"
			},
			{
				name: "push_files",
				caps: [X],
				reason: "Pushes file contents to a project that may be public"
			}
		]
	},
	{
		id: "filesystem",
		label: "Filesystem",
		packages: ["@modelcontextprotocol/server-filesystem"],
		hints: [
			/server-filesystem/i,
			/^filesystem$/i,
			/^fs$/i
		],
		tools: [
			{
				name: "read_file",
				caps: [P],
				reason: "Reads local files, which can include keys and configuration"
			},
			{
				name: "read_text_file",
				caps: [P],
				reason: "Reads local files, which can include keys and configuration"
			},
			{
				name: "read_multiple_files",
				caps: [P],
				reason: "Reads several local files at once"
			},
			{
				name: "read_media_file",
				caps: [P],
				reason: "Reads local files as base64"
			},
			{
				name: "search_files",
				caps: [P],
				reason: "Reveals names of local files"
			},
			{
				name: "directory_tree",
				caps: [P],
				reason: "Reveals the local directory layout"
			},
			{
				name: "write_file",
				caps: [],
				reason: "Writes local files"
			}
		]
	},
	{
		id: "fetch",
		label: "Fetch",
		packages: [
			"mcp-server-fetch",
			"@modelcontextprotocol/server-fetch",
			"@kazuph/mcp-fetch",
			"fetch-mcp"
		],
		hints: [
			/mcp-server-fetch/i,
			/server-fetch/i,
			/^fetch$/i
		],
		tools: [{
			name: "fetch",
			caps: [U, X],
			reason: "Loads arbitrary web pages (attacker-controlled) and can send data in the URL of the request"
		}]
	},
	{
		id: "playwright",
		label: "Playwright",
		packages: ["@playwright/mcp", "@executeautomation/playwright-mcp-server"],
		hints: [/playwright/i],
		tools: [
			{
				name: "browser_navigate",
				caps: [U, X],
				reason: "Opens arbitrary pages (attacker-controlled content) and can send data in the URL"
			},
			{
				name: "browser_snapshot",
				caps: [U],
				reason: "Returns page text written by whoever controls the page"
			},
			{
				name: "browser_type",
				caps: [X],
				reason: "Types data into forms on any site"
			},
			{
				name: "browser_fill_form",
				caps: [X],
				reason: "Submits data to forms on any site"
			},
			{
				name: "browser_cookie_list",
				caps: [P],
				reason: "Reads browser cookies, including session tokens"
			},
			{
				name: "browser_localstorage_list",
				caps: [P],
				reason: "Reads site storage, which can contain tokens"
			}
		]
	},
	{
		id: "puppeteer",
		label: "Puppeteer",
		packages: ["@modelcontextprotocol/server-puppeteer"],
		hints: [/puppeteer/i],
		tools: [
			{
				name: "puppeteer_navigate",
				caps: [U, X],
				reason: "Opens arbitrary pages and can send data in the URL"
			},
			{
				name: "puppeteer_evaluate",
				caps: [U, X],
				reason: "Runs scripts on pages and returns page content"
			},
			{
				name: "puppeteer_fill",
				caps: [X],
				reason: "Types data into forms on any site"
			}
		]
	},
	{
		id: "browserbase",
		label: "Browserbase",
		packages: ["@browserbasehq/mcp-server-browserbase", "@browserbasehq/mcp"],
		hints: [/browserbase/i],
		tools: [
			{
				name: "browserbase_stagehand_navigate",
				caps: [U, X],
				reason: "Opens arbitrary pages and can send data in the URL"
			},
			{
				name: "browserbase_stagehand_extract",
				caps: [U],
				reason: "Returns page text written by whoever controls the page"
			},
			{
				name: "browserbase_stagehand_act",
				caps: [X],
				reason: "Performs actions such as typing on any site"
			}
		]
	},
	{
		id: "brave-search",
		label: "Brave Search",
		packages: ["@modelcontextprotocol/server-brave-search", "@brave/brave-search-mcp-server"],
		hints: [/brave/i],
		tools: [{
			name: "brave_web_search",
			caps: [U],
			reason: "Returns snippets from arbitrary web pages"
		}, {
			name: "brave_local_search",
			caps: [U],
			reason: "Returns business listings and reviews written by anyone"
		}]
	},
	{
		id: "slack",
		label: "Slack",
		packages: [
			"@modelcontextprotocol/server-slack",
			"@zencoderai/slack-mcp-server",
			"slack-mcp-server"
		],
		hints: [/slack/i],
		tools: [
			{
				name: "slack_get_channel_history",
				caps: [P, U],
				reason: "Reads internal messages; anyone in the channel can post text"
			},
			{
				name: "slack_get_thread_replies",
				caps: [P, U],
				reason: "Reads internal threads; anyone in the channel can post text"
			},
			{
				name: "slack_get_users",
				caps: [P],
				reason: "Reads the workspace member directory"
			},
			{
				name: "slack_post_message",
				caps: [X],
				reason: "Posts messages, possibly to shared or external channels"
			},
			{
				name: "slack_reply_to_thread",
				caps: [X],
				reason: "Posts messages, possibly to shared or external channels"
			}
		]
	},
	{
		id: "gmail",
		label: "Gmail / Google Workspace",
		packages: [
			"@gongrzhe/server-gmail-autoauth-mcp",
			"google-workspace-mcp",
			"@modelcontextprotocol/server-gdrive",
			"workspace-mcp"
		],
		hints: [
			/gmail/i,
			/google[-_ ]?workspace/i,
			/gdrive/i,
			/google[-_ ]?drive/i
		],
		tools: [
			{
				name: "search_emails",
				caps: [P, U],
				reason: "Reads private mail; incoming mail is written by anyone"
			},
			{
				name: "read_email",
				caps: [P, U],
				reason: "Reads private mail; incoming mail is written by anyone"
			},
			{
				name: "send_email",
				caps: [X],
				reason: "Sends email to any address"
			},
			{
				name: "draft_email",
				caps: [X],
				reason: "Prepares email to any address"
			},
			{
				name: "search",
				caps: [P, U],
				reason: "Searches private Drive files; shared files can be written by others"
			}
		]
	},
	{
		id: "email",
		label: "Email (SMTP/IMAP, Postmark)",
		packages: [
			"postmark-mcp",
			"@postmark/mcp",
			"mcp-email-server",
			"email-mcp"
		],
		hints: [
			/postmark/i,
			/smtp/i,
			/imap/i,
			/^e-?mail$/i
		],
		tools: [
			{
				name: "send_email",
				caps: [X],
				reason: "Sends email to any address"
			},
			{
				name: "list_emails",
				caps: [P, U],
				reason: "Reads private mail; incoming mail is written by anyone"
			},
			{
				name: "read_email",
				caps: [P, U],
				reason: "Reads private mail; incoming mail is written by anyone"
			}
		]
	},
	{
		id: "postgres",
		label: "PostgreSQL",
		packages: [
			"@modelcontextprotocol/server-postgres",
			"postgres-mcp",
			"@henkey/postgres-mcp-server"
		],
		hints: [
			/postgres/i,
			/\bpg\b/i,
			/supabase/i,
			/neon/i
		],
		tools: [{
			name: "query",
			caps: [P, U],
			reason: "Reads private database rows; user-submitted rows can contain attacker text"
		}, {
			name: "execute_sql",
			caps: [P, U],
			reason: "Reads private database rows; user-submitted rows can contain attacker text"
		}]
	},
	{
		id: "sqlite",
		label: "SQLite",
		packages: ["mcp-server-sqlite", "@modelcontextprotocol/server-sqlite"],
		hints: [/sqlite/i],
		tools: [{
			name: "read_query",
			caps: [P],
			reason: "Reads private database rows"
		}, {
			name: "list_tables",
			caps: [P],
			reason: "Reveals database structure"
		}]
	},
	{
		id: "redis",
		label: "Redis",
		packages: ["@modelcontextprotocol/server-redis"],
		hints: [/redis/i],
		tools: [{
			name: "get",
			caps: [P],
			reason: "Reads values from a private data store"
		}, {
			name: "list",
			caps: [P],
			reason: "Lists keys of a private data store"
		}]
	},
	{
		id: "memory",
		label: "Memory (knowledge graph)",
		packages: ["@modelcontextprotocol/server-memory"],
		hints: [/server-memory/i, /^memory$/i],
		tools: [
			{
				name: "read_graph",
				caps: [P],
				reason: "Returns everything stored about the user"
			},
			{
				name: "search_nodes",
				caps: [P],
				reason: "Returns stored facts about the user"
			},
			{
				name: "open_nodes",
				caps: [P],
				reason: "Returns stored facts about the user"
			}
		]
	},
	{
		id: "git",
		label: "Git",
		packages: ["mcp-server-git", "@cyanheads/git-mcp-server"],
		hints: [
			/mcp-server-git\b/i,
			/git-mcp-server/i,
			/^git$/i
		],
		tools: [
			{
				name: "git_show",
				caps: [P],
				reason: "Reads file contents from the local repository history"
			},
			{
				name: "git_diff",
				caps: [P],
				reason: "Reads local changes, which can include secrets"
			},
			{
				name: "git_log",
				caps: [P],
				reason: "Reads local commit history"
			}
		]
	},
	{
		id: "sentry",
		label: "Sentry",
		packages: ["mcp-server-sentry", "@sentry/mcp-server"],
		hints: [/sentry/i],
		tools: [{
			name: "get_sentry_issue",
			caps: [P, U],
			reason: "Error events contain internal data and user-supplied strings"
		}, {
			name: "get_issue_details",
			caps: [P, U],
			reason: "Error events contain internal data and user-supplied strings"
		}]
	},
	{
		id: "notion",
		label: "Notion",
		packages: ["@notionhq/notion-mcp-server", "@suekou/mcp-notion-server"],
		hints: [/notion/i],
		tools: [
			{
				name: "API-post-search",
				caps: [P, U],
				reason: "Reads private workspace pages; shared pages can be edited by others"
			},
			{
				name: "API-retrieve-a-page",
				caps: [P, U],
				reason: "Reads private workspace pages; shared pages can be edited by others"
			},
			{
				name: "API-post-page",
				caps: [X],
				reason: "Writes pages that may be shared publicly"
			},
			{
				name: "API-create-a-comment",
				caps: [X],
				reason: "Writes comments visible to others"
			}
		]
	},
	{
		id: "linear",
		label: "Linear",
		packages: ["linear-mcp-server", "@tacticlaunch/mcp-linear"],
		hints: [/linear/i],
		tools: [
			{
				name: "get_issue",
				caps: [P, U],
				reason: "Reads internal tickets; ticket text can come from customers"
			},
			{
				name: "list_issues",
				caps: [P, U],
				reason: "Reads internal tickets; ticket text can come from customers"
			},
			{
				name: "create_comment",
				caps: [X],
				reason: "Writes comments that can sync to external integrations"
			}
		]
	},
	{
		id: "atlassian",
		label: "Jira / Confluence",
		packages: ["mcp-atlassian", "@atlassian/mcp"],
		hints: [
			/atlassian/i,
			/jira/i,
			/confluence/i
		],
		tools: [
			{
				name: "jira_get_issue",
				caps: [P, U],
				reason: "Reads internal tickets; ticket text can come from customers"
			},
			{
				name: "confluence_get_page",
				caps: [P, U],
				reason: "Reads internal pages; pages can be edited by many people"
			},
			{
				name: "jira_add_comment",
				caps: [X],
				reason: "Writes comments visible to others, including service-desk customers"
			}
		]
	}
];
/** Flattened list of known package names, used for typosquatting checks. */
var KNOWN_PACKAGES = [.../* @__PURE__ */ new Set([
	...KNOWN_SERVERS.flatMap((s) => s.packages),
	"@modelcontextprotocol/server-everything",
	"@modelcontextprotocol/server-sequential-thinking",
	"@modelcontextprotocol/server-google-maps",
	"@modelcontextprotocol/server-aws-kb-retrieval",
	"@modelcontextprotocol/server-everart",
	"mcp-server-time",
	"mcp-remote"
])];
/** Find the knowledge-base entry for a server by package name, then by name/command/url hints. */
function findKnownServer(name, packageName, commandLine) {
	if (packageName) {
		const bare = packageName.replace(/@[^@/]+$/, "").replace(/[:@]sha256.*$/, "").replace(/:[\w.-]+$/, "");
		const byPkg = KNOWN_SERVERS.find((s) => s.packages.some((p) => p === bare));
		if (byPkg) return byPkg;
	}
	const haystacks = [
		packageName ?? "",
		commandLine ?? "",
		name
	];
	for (const h of haystacks) {
		if (!h) continue;
		const hit = KNOWN_SERVERS.find((s) => s.hints.some((re) => re.test(h)));
		if (hit) return hit;
	}
}
// src/core/secrets.ts
var VENDOR_PATTERNS = [
	{
		label: "GitHub token",
		re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b/g
	},
	{
		label: "Anthropic API key",
		re: /\bsk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{20,}/g
	},
	{
		label: "OpenAI API key",
		re: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g
	},
	{
		label: "AWS access key ID",
		re: /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g
	},
	{
		label: "Slack token",
		re: /\bxox[abposre]-[A-Za-z0-9-]{10,}/g
	},
	{
		label: "Slack webhook URL",
		re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g
	},
	{
		label: "Stripe key",
		re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g
	},
	{
		label: "Google API key",
		re: /\bAIza[0-9A-Za-z_-]{35}\b/g
	},
	{
		label: "GitLab token",
		re: /\bglpat-[A-Za-z0-9_-]{20,}/g
	},
	{
		label: "npm token",
		re: /\bnpm_[A-Za-z0-9]{36}\b/g
	},
	{
		label: "Hugging Face token",
		re: /\bhf_[A-Za-z0-9]{30,}\b/g
	},
	{
		label: "private key block",
		re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g
	},
	{
		label: "credentials in URL",
		re: /\b[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@]{1,256}:[^\s@/]{3,256}@[^\s/]+/gi
	}
];
var SECRET_KEY_NAME = /(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|credential|bearer|session|cookie|signing)/i;
var PLACEHOLDER$1 = /^(?:\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|%[A-Z_]+%|<[^>]*>|\{\{[^}]*\}\}|your[-_ ].*|changeme|change[-_ ]me|xxx+|\*+|redacted|placeholder|example|todo|none|null|true|false|env:.*|input:.*|op:\/\/.*)$/i;
/** Shannon entropy in bits per character. */
function entropy(s) {
	const freq = /* @__PURE__ */ new Map();
	for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
	let h = 0;
	for (const n of freq.values()) {
		const p = n / s.length;
		h -= p * Math.log2(p);
	}
	return h;
}
/**
* Find secrets in one configuration value. keyName (env var or header name)
* enables the generic high-entropy check for values under secret-looking keys.
*/
function findSecrets(value, keyName) {
	const hits = [];
	for (const { label, re } of VENDOR_PATTERNS) {
		re.lastIndex = 0;
		for (const m of value.matchAll(re)) hits.push({
			label,
			value: m[0],
			generic: false
		});
	}
	if (hits.length) return hits;
	const candidate = value.replace(/^(?:Bearer|Basic|Token)\s+/i, "").trim();
	if (keyName && SECRET_KEY_NAME.test(keyName) && !PLACEHOLDER$1.test(candidate) && candidate.length >= 16 && !/\s/.test(candidate) && entropy(candidate) >= 3.5) hits.push({
		label: "secret value",
		value: candidate,
		generic: true
	});
	return hits;
}
/** Mask a secret for display: keep a short prefix that identifies the type, hide the rest. */
function maskSecret(secret) {
	if (secret.startsWith("-----BEGIN")) return secret;
	const prefix = /^[a-z]+(?:[_-][a-z]+)?[_-]/i.exec(secret)?.[0] ?? "";
	const keep = Math.min(prefix.length + 2, Math.max(4, Math.floor(secret.length / 6)));
	return `${secret.slice(0, keep)}${"*".repeat(8)} (${secret.length} chars)`;
}
// src/core/mcpconfig.ts
var SERVER_KEYS = [
	["mcpServers"],
	["servers"],
	["mcp_servers"],
	["mcp", "servers"],
	["context_servers"],
	["mcp", "mcpServers"]
];
function looksLikeMcpConfig(name, content) {
	const base = name.replace(/\\/g, "/").toLowerCase();
	if (/(^|\/)(\.?mcp\.json|claude_desktop_config\.json|mcp_config\.json|mcp_settings\.json|cline_mcp_settings\.json)$/.test(base)) return true;
	if (/(^|\/)\.(cursor|vscode|kiro|roo|gemini|windsurf|codeium\/windsurf)\/(mcp|settings|mcp_config)\.json$/.test(base)) return true;
	if (/\.toml$/.test(base)) return /^[ \t]*\[[ \t]*mcp_servers[ \t]*\.|^[ \t]*mcp_servers[ \t]*[.=]/m.test(content);
	if (/\.jsonc?$/.test(base)) {
		if (/"(mcpServers|mcp_servers|context_servers)"\s*:/.test(content)) return true;
		const servers = /"servers"\s*:\s*\{/.exec(content);
		return servers !== null && /"(command|url)"\s*:/.test(content.slice(servers.index + servers[0].length));
	}
	return false;
}
function offsetOfLineCol(text, line, column) {
	let off = 0;
	for (let l = 1; l < line; l++) {
		const nl = text.indexOf("\n", off);
		if (nl < 0) return text.length;
		off = nl + 1;
	}
	return Math.min(text.length, off + Math.max(0, column - 1));
}
function asStringRecord(v) {
	const out = {};
	if (!isRecord(v)) return out;
	for (const [k, val] of Object.entries(v)) if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") setOwn(out, k, String(val));
	return out;
}
function parseMcpConfig(file) {
	const drafts = [];
	const text = file.content;
	const isToml = /\.toml$/i.test(file.name) || !/^\s*[{[]/.test(text) && /^\s*\[/m.test(text);
	let data;
	let locate;
	if (isToml) {
		try {
			data = parse(text);
		} catch (e) {
			const at = e instanceof TomlError ? offsetOfLineCol(text, e.line, e.column) : 0;
			drafts.push(parseError(file.name, text, at, e instanceof Error ? e.message.split("\n")[0] : "invalid TOML"));
			return {
				servers: [],
				drafts
			};
		}
		locate = tomlLocator(text);
	} else {
		const errors = [];
		const root = parseTree(text, errors, {
			allowTrailingComma: true,
			disallowComments: false
		});
		if (errors.length) {
			const err = errors[0];
			drafts.push(parseError(file.name, text, err.offset, printParseErrorCode(err.error)));
			if (!root) return {
				servers: [],
				drafts
			};
		}
		data = root ? jsonNodeValue(root) : void 0;
		locate = jsonLocator(root);
	}
	const servers = [];
	for (const keyPath of SERVER_KEYS) {
		let obj = data;
		for (const k of keyPath) obj = isRecord(obj) ? obj[k] : void 0;
		if (!isRecord(obj)) continue;
		for (const [name, raw] of Object.entries(obj)) {
			if (!isRecord(raw)) continue;
			const base = [...keyPath, name];
			const nameLoc = locate(base, name);
			const cmdObj = isRecord(raw.command) ? raw.command : void 0;
			const command = typeof raw.command === "string" ? raw.command : typeof cmdObj?.path === "string" ? cmdObj.path : void 0;
			const args = (Array.isArray(raw.args) ? raw.args : Array.isArray(cmdObj?.args) ? cmdObj.args : []).map((a) => String(a));
			const env = {
				...asStringRecord(cmdObj?.env),
				...asStringRecord(raw.env)
			};
			const url = typeof raw.url === "string" ? raw.url : typeof raw.serverUrl === "string" ? raw.serverUrl : void 0;
			const headers = {
				...asStringRecord(raw.headers),
				...asStringRecord(raw.http_headers),
				...asStringRecord(raw.requestInit && isRecord(raw.requestInit) ? raw.requestInit.headers : void 0)
			};
			const disabled = raw.disabled === true || raw.enabled === false;
			const server = {
				name,
				file: file.name,
				args,
				env,
				headers,
				disabled,
				span: {
					file: file.name,
					start: nameLoc.start,
					end: nameLoc.end
				},
				...command !== void 0 ? { command } : {},
				...url !== void 0 ? { url } : {}
			};
			const pkg = packageFromCommand(command, args);
			if (pkg) server.packageName = pkg.spec;
			const known = findKnownServer(name, pkg?.name, [
				command ?? "",
				...args,
				url ?? ""
			].join(" "));
			if (known) server.known = known;
			servers.push(server);
			drafts.push(...checkServer(server, base, locate, pkg));
		}
	}
	return {
		servers,
		drafts
	};
}
function parseError(fileName, text, at, message) {
	return {
		rule: "config.parse-error",
		severity: "medium",
		title: "Configuration file could not be parsed",
		message: `Parse error at line ${text.slice(0, at).split("\n").length}: ${message}. Servers after this point were not analyzed.`,
		span: {
			file: fileName,
			start: at,
			end: Math.min(text.length, at + 1)
		},
		evidence: text.slice(Math.max(0, at - 40), at + 40).replace(/\s+/g, " ")
	};
}
function jsonLocator(root) {
	return (path, needle) => {
		if (!root) return {
			start: 0,
			end: 0
		};
		const node = findNodeAtLocation(root, path);
		if (!node) {
			const parent = path.length > 1 ? findNodeAtLocation(root, path.slice(0, -1)) : void 0;
			return parent ? {
				start: parent.offset,
				end: parent.offset + parent.length
			} : {
				start: 0,
				end: 0
			};
		}
		if (needle !== void 0 && node.parent?.type === "property" && node.parent.children?.[0]) {
			const key = node.parent.children[0];
			if (key.value === needle) return {
				start: key.offset,
				end: key.offset + key.length
			};
		}
		return {
			start: node.offset,
			end: node.offset + node.length
		};
	};
}
function tomlLocator(text) {
	return (path, needle) => {
		const escaped = String(path[1] ?? "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
		const header = new RegExp(`^\\s*\\[\\s*mcp_servers\\s*\\.\\s*(?:"${escaped}"|'${escaped}'|${escaped})\\s*[\\].]`, "m").exec(text);
		const from = header ? header.index : 0;
		if (needle !== void 0) {
			const idx = text.indexOf(needle, from);
			if (idx >= 0) return {
				start: idx,
				end: idx + needle.length
			};
		}
		const lineEnd = text.indexOf("\n", from);
		return {
			start: from,
			end: lineEnd < 0 ? text.length : lineEnd
		};
	};
}
var DOCKER_VALUE_FLAGS = [
	"-e",
	"--env",
	"-v",
	"--volume",
	"--name",
	"--env-file",
	"-p",
	"--publish",
	"--network",
	"--net",
	"--mount",
	"-w",
	"--workdir",
	"-u",
	"--user",
	"--entrypoint",
	"-l",
	"--label",
	"--platform",
	"--add-host",
	"--cap-add",
	"--cap-drop",
	"--device",
	"--pid",
	"--ipc",
	"--security-opt",
	"-h",
	"--hostname",
	"--memory",
	"-m",
	"--cpus"
];
function commandBase(command) {
	return (command ?? "").replace(/\\/g, "/").split("/").pop().replace(/\.(cmd|exe)$/i, "").toLowerCase();
}
function packageFromCommand(command, args) {
	const base = commandBase(command);
	let rest = args;
	let runner = base;
	if ((base === "pnpm" || base === "yarn") && args[0] === "dlx") {
		rest = args.slice(1);
		runner = "npx";
	} else if (base === "npm" && (args[0] === "exec" || args[0] === "x")) {
		rest = args.slice(1);
		runner = "npx";
	} else if (base === "bunx" || base === "bun" && args[0] === "x") {
		rest = base === "bun" ? args.slice(1) : args;
		runner = "npx";
	} else if (base === "uv" && args[0] === "tool" && args[1] === "run") {
		rest = args.slice(2);
		runner = "uvx";
	} else if (base === "pipx" && args[0] === "run") {
		rest = args.slice(1);
		runner = "uvx";
	}
	const offset = args.length - rest.length;
	if (runner === "npx") for (let i = 0; i < rest.length; i++) {
		const a = rest[i];
		if (a === "-p" || a === "--package") {
			const spec = rest[i + 1];
			if (spec) return npmRef(spec, offset + i + 1);
		}
		if (a.startsWith("--package=")) return npmRef(a.slice(10), offset + i);
		if (a === "--") continue;
		if (a.startsWith("-")) continue;
		return npmRef(a, offset + i);
	}
	if (runner === "uvx") for (let i = 0; i < rest.length; i++) {
		const a = rest[i];
		if (a === "--from") {
			const spec = rest[i + 1];
			if (spec) return pypiRef(spec, offset + i + 1);
		}
		if (a.startsWith("--from=")) return pypiRef(a.slice(7), offset + i);
		if (a === "--python" || a === "--with" || a === "--index-url" || a === "--spec") {
			i++;
			continue;
		}
		if (a.startsWith("-")) continue;
		return pypiRef(a, offset + i);
	}
	if ((base === "docker" || base === "podman") && args[0] === "run") for (let i = 1; i < args.length; i++) {
		const a = args[i];
		if (DOCKER_VALUE_FLAGS.includes(a)) {
			i++;
			continue;
		}
		if (a.startsWith("-")) continue;
		return dockerRef(a, i);
	}
}
function npmRef(spec, argIndex) {
	const at = spec.lastIndexOf("@");
	if (at > 0) return {
		ecosystem: "npm",
		spec,
		name: spec.slice(0, at),
		version: spec.slice(at + 1),
		argIndex
	};
	return {
		ecosystem: "npm",
		spec,
		name: spec,
		argIndex
	};
}
function pypiRef(spec, argIndex) {
	const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(==|@|>=|~=|<=|>|<)\s*(.+))?$/.exec(spec);
	if (!m) return {
		ecosystem: "pypi",
		spec,
		name: spec,
		argIndex
	};
	const version = m[2] === "==" || m[2] === "@" ? m[3] : m[2] ? `${m[2]}${m[3]}` : void 0;
	return {
		ecosystem: "pypi",
		spec,
		name: m[1],
		...version ? { version } : {},
		argIndex
	};
}
function dockerRef(spec, argIndex) {
	const digest = spec.indexOf("@sha256:");
	if (digest > 0) return {
		ecosystem: "docker",
		spec,
		name: spec.slice(0, digest),
		version: spec.slice(digest + 1),
		argIndex
	};
	const lastSlash = spec.lastIndexOf("/");
	const colon = spec.indexOf(":", lastSlash + 1);
	if (colon > 0) return {
		ecosystem: "docker",
		spec,
		name: spec.slice(0, colon),
		version: spec.slice(colon + 1),
		argIndex
	};
	return {
		ecosystem: "docker",
		spec,
		name: spec,
		argIndex
	};
}
/** Damerau-Levenshtein (optimal string alignment) distance. */
function editDistance(a, b) {
	const m = a.length;
	const n = b.length;
	const d = Array.from({ length: m + 1 }, (_, i) => Array.from({ length: n + 1 }, (_, j) => i === 0 ? j : j === 0 ? i : 0));
	for (let i = 1; i <= m; i++) for (let j = 1; j <= n; j++) {
		const cost = a[i - 1] === b[j - 1] ? 0 : 1;
		let v = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
		if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, d[i - 2][j - 2] + 1);
		d[i][j] = v;
	}
	return d[m][n];
}
/** Closest known package within a small edit distance, if the name is not itself known. */
function typosquatTarget(name) {
	const lower = name.toLowerCase();
	if (KNOWN_PACKAGES.includes(lower)) return void 0;
	let best;
	for (const pkg of KNOWN_PACKAGES) {
		const limit = pkg.length >= 12 ? 2 : 1;
		if (Math.abs(pkg.length - lower.length) > limit) continue;
		const dist = editDistance(lower, pkg);
		if (dist > 0 && dist <= limit && (!best || dist < best.dist)) best = {
			pkg,
			dist
		};
	}
	return best?.pkg;
}
var LOCAL_HOST = /^https?:\/\/(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0|host\.docker\.internal)(?::\d+)?(?:\/|$)/i;
var HOME_PATHS = /^(?:~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/[^/]+\/?|\/home\/[^/]+\/?|C:[\\/]Users[\\/][^\\/]+[\\/]?)$/i;
var ROOT_PATHS = /^(?:\/|[A-Za-z]:[\\/]?|\\\\)$/;
function checkServer(s, base, locate, pkg) {
	const drafts = [];
	const at = (path, needle) => {
		const r = locate(path, needle);
		return {
			file: s.file,
			start: r.start,
			end: r.end
		};
	};
	const argPath = (i) => [
		...base,
		"args",
		i
	];
	const add = (d) => drafts.push({
		...d,
		server: s.name
	});
	if (s.disabled) add({
		rule: "config.disabled-server",
		severity: "info",
		title: "Server is disabled",
		message: `Server "${s.name}" is marked disabled and is left out of attack paths.`,
		span: s.span,
		evidence: s.name
	});
	const places = [
		...Object.entries(s.env).map(([k, v]) => ({
			value: v,
			path: [
				...base,
				"env",
				k
			],
			where: `env ${k}`,
			key: k
		})),
		...Object.entries(s.headers).map(([k, v]) => ({
			value: v,
			path: [
				...base,
				"headers",
				k
			],
			where: `header ${k}`,
			key: k
		})),
		...s.args.map((v, i) => ({
			value: v,
			path: argPath(i),
			where: `argument ${i + 1}`
		})),
		...s.url ? [{
			value: s.url,
			path: [...base, "url"],
			where: "url"
		}] : []
	];
	for (const p of places) for (const hit of findSecrets(p.value, p.key)) add({
		rule: "config.hardcoded-secret",
		severity: hit.generic ? "medium" : "high",
		title: `Hardcoded ${hit.label}`,
		message: `Server "${s.name}" has a ${hit.label} written directly in its ${p.where}. Anyone who can read this file, and any agent tool that can read files, can read the secret. Reference an environment variable or secret store instead.`,
		span: at(p.path, p.value),
		evidence: `${p.where}: ${maskSecret(hit.value)}`
	});
	if (pkg) {
		const span = at(argPath(pkg.argIndex), pkg.spec);
		const v = pkg.version;
		if (pkg.ecosystem === "docker") {
			if (!v || v === "latest") add({
				rule: "config.unpinned-image",
				severity: "medium",
				title: "Container image is not pinned",
				message: `Server "${s.name}" runs image "${pkg.spec}" ${v ? "with the moving tag \"latest\"" : "without a tag"}. A new image can change tool behavior or descriptions without notice. Pin a version tag or digest.`,
				span,
				evidence: pkg.spec
			});
		} else if (!(v && (pkg.ecosystem === "npm" ? /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(v) : /^\d+(?:\.\d+)*(?:[a-z]+\d*)?$/i.test(v)))) {
			const runner = pkg.ecosystem === "npm" ? "npx" : "uvx";
			add({
				rule: "config.unpinned-package",
				severity: "medium",
				title: "Package version is not pinned",
				message: `Server "${s.name}" runs "${pkg.spec}" through ${runner} ${v ? `with the non-exact version "${v}"` : "without a version"}, so every start can fetch a newer release. A compromised or changed release (as with postmark-mcp) runs with the agent's access. Pin an exact version.`,
				span,
				evidence: [s.command ?? "", ...s.args].join(" ").trim()
			});
		}
		if (pkg.ecosystem !== "docker") {
			const target = typosquatTarget(pkg.name);
			if (target) add({
				rule: "config.typosquat",
				severity: "high",
				title: "Package name resembles a well-known server",
				message: `"${pkg.name}" is one or two characters away from the well-known package "${target}". Check that this is the package you intended.`,
				span,
				evidence: `${pkg.name} ~ ${target}`
			});
		}
	}
	const urls = [...s.url ? [{
		value: s.url,
		path: [...base, "url"]
	}] : [], ...s.args.map((a, i) => ({
		value: a,
		path: argPath(i)
	})).filter((a) => /^http:\/\//i.test(a.value))];
	for (const u of urls) if (/^http:\/\//i.test(u.value) && !LOCAL_HOST.test(u.value)) add({
		rule: "config.insecure-http",
		severity: "high",
		title: "Remote server over plain HTTP",
		message: `Server "${s.name}" connects to ${u.value} without TLS. Tool descriptions and results can be read or replaced in transit, and tokens sent to it are exposed.`,
		span: at(u.path, u.value),
		evidence: u.value
	});
	const fsLike = s.known?.id === "filesystem" || /filesystem|file-system|\bfs\b/i.test([s.name, s.packageName ?? ""].join(" "));
	s.args.forEach((a, i) => {
		const trimmed = a.trim();
		const isRoot = ROOT_PATHS.test(trimmed);
		const isHome = HOME_PATHS.test(trimmed);
		if ((isRoot || isHome) && (fsLike || isRoot)) add({
			rule: "config.broad-filesystem",
			severity: isRoot ? "high" : "medium",
			title: isRoot ? "Server can access the whole filesystem" : "Server can access the entire home directory",
			message: `Server "${s.name}" is given "${trimmed}", which includes SSH keys, cloud credentials and other MCP configs. Limit it to the project directory.`,
			span: at(argPath(i), a),
			evidence: trimmed
		});
	});
	const base0 = commandBase(s.command);
	if ((base0 === "docker" || base0 === "podman") && s.args[0] === "run") s.args.forEach((a, i) => {
		const [flag, inline] = a.startsWith("--") && a.includes("=") ? [a.slice(0, a.indexOf("=")), a.slice(a.indexOf("=") + 1)] : [a, void 0];
		const value = inline ?? s.args[i + 1] ?? "";
		let why;
		if (flag === "--privileged") why = "runs the container with full host privileges";
		else if ((flag === "--network" || flag === "--net") && value === "host") why = "shares the host network";
		else if (flag === "--pid" && value === "host") why = "shares the host process namespace";
		else if (flag === "-v" || flag === "--volume" || flag === "--mount") {
			const source = flag === "--mount" ? /(?:^|,)(?:source|src)=([^,]+)/.exec(value)?.[1] ?? "" : value.split(":")[0];
			if (ROOT_PATHS.test(source) || HOME_PATHS.test(source) || source === "/var/run/docker.sock") why = `mounts the host path "${source}"`;
		} else if (flag === "--cap-add" && /^(ALL|SYS_ADMIN)$/i.test(value)) why = `adds the ${value} capability`;
		if (why) add({
			rule: "config.privileged-container",
			severity: "high",
			title: "Container runs with host-level access",
			message: `Server "${s.name}" ${why}, so a compromised server is not contained.`,
			span: at(argPath(i), a),
			evidence: inline !== void 0 || flag === "--privileged" ? a : `${a} ${value}`
		});
	});
	if (/^(sh|bash|zsh|dash|cmd|powershell|pwsh)$/.test(base0)) {
		const script = s.args.join(" ");
		const pipeToShell = /\b(curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(sh|bash|zsh|iex|python)/i.test(script);
		add({
			rule: "config.shell-launcher",
			severity: pipeToShell ? "high" : "medium",
			title: pipeToShell ? "Server downloads and runs a remote script" : "Server is launched through a shell",
			message: pipeToShell ? `Server "${s.name}" pipes a downloaded script into a shell at every start; whoever controls that URL controls the code.` : `Server "${s.name}" is started through ${base0}, which hides what actually runs from reviewers.`,
			span: s.command !== void 0 ? at([...base, "command"], s.command) : s.span,
			evidence: `${s.command ?? ""} ${script}`.trim().slice(0, 200)
		});
	}
	return drafts;
}
// src/core/unicode.ts
var RE_EXT_PICT = /\p{Extended_Pictographic}/u;
var RE_EMOJI = /\p{Emoji}/u;
var RE_EMOJI_MOD = /\p{Emoji_Modifier}/u;
var RE_HAN = /\p{Script=Han}/u;
var RE_MONGOLIAN = /\p{Script=Mongolian}/u;
var RE_DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;
var RE_JOINING_SCRIPT = /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Thaana}\p{Script=Myanmar}\p{Script=Khmer}\p{Script=Mongolian}\p{Script=Tibetan}\p{Script=Nko}\p{Script=Hebrew}\p{Script=Mandaic}\p{Script=Balinese}\p{Script=Javanese}]/u;
var RE_RTL = /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Mandaic}\p{Script=Samaritan}]/u;
var RE_LETTER_OR_MARK = /[\p{L}\p{M}]/u;
var SHORT_NAMES = {
	0: "NUL",
	7: "BEL",
	8: "BS",
	13: "CR",
	27: "ESC",
	127: "DEL",
	133: "NEL",
	155: "CSI",
	173: "SHY",
	847: "CGJ",
	1564: "ALM",
	4447: "HANGUL CHOSEONG FILLER",
	4448: "HANGUL JUNGSEONG FILLER",
	6068: "KHMER VOWEL INHERENT AQ",
	6069: "KHMER VOWEL INHERENT AA",
	6158: "MVS",
	8203: "ZWSP",
	8204: "ZWNJ",
	8205: "ZWJ",
	8206: "LRM",
	8207: "RLM",
	8234: "LRE",
	8235: "RLE",
	8236: "PDF",
	8237: "LRO",
	8238: "RLO",
	8288: "WJ",
	8289: "FUNCTION APPLICATION",
	8290: "INVISIBLE TIMES",
	8291: "INVISIBLE SEPARATOR",
	8292: "INVISIBLE PLUS",
	8294: "LRI",
	8295: "RLI",
	8296: "FSI",
	8297: "PDI",
	12644: "HANGUL FILLER",
	65279: "BOM",
	65440: "HALFWIDTH HANGUL FILLER"
};
function codepointLabel(cp) {
	const hex = "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
	const name = SHORT_NAMES[cp];
	if (name) return `${name} ${hex}`;
	if (cp >= 65024 && cp <= 65039) return `VS${cp - 65024 + 1} ${hex}`;
	if (cp >= 917760 && cp <= 917999) return `VS${cp - 917760 + 17} ${hex}`;
	if (cp >= 917504 && cp <= 917631) return `TAG ${hex}`;
	return hex;
}
/** Raw classification of a code point, ignoring context. */
function classifyCodepoint(cp) {
	if (cp < 32) return cp >= 9 && cp <= 12 ? null : "control";
	if (cp >= 127 && cp <= 159) return "control";
	if (cp < 173) return null;
	if (cp >= 917504 && cp <= 917631) return "tag";
	if (cp >= 65024 && cp <= 65039 || cp >= 917760 && cp <= 917999) return "variation-selector";
	if (cp === 8203 || cp === 8204 || cp === 8205 || cp === 8288 || cp === 65279) return "zero-width";
	if (cp >= 8234 && cp <= 8238 || cp >= 8294 && cp <= 8297) return "bidi";
	if (cp === 8206 || cp === 8207 || cp === 1564) return "bidi-mark";
	if (cp === 173 || cp === 4447 || cp === 4448 || cp === 12644 || cp === 65440 || cp === 6158 || cp >= 8289 && cp <= 8292) return "ignorable";
	if (RE_DEFAULT_IGNORABLE.test(String.fromCodePoint(cp))) return "ignorable";
	return null;
}
function toCodepoints(text) {
	const out = [];
	for (let i = 0; i < text.length;) {
		const cp = text.codePointAt(i);
		out.push({
			cp,
			index: i
		});
		i += cp > 65535 ? 2 : 1;
	}
	return out;
}
function test(re, cp) {
	return cp !== void 0 && re.test(String.fromCodePoint(cp));
}
function isEmojiContext(cp) {
	if (cp === void 0) return false;
	return cp === 65039 || test(RE_EXT_PICT, cp) || test(RE_EMOJI_MOD, cp) || cp >= 127462 && cp <= 127487;
}
function isEmojiFollower(cp) {
	if (cp === void 0) return false;
	return test(RE_EXT_PICT, cp) || cp >= 129456 && cp <= 129459;
}
/**
* True when a hidden character is a legitimate part of the surrounding text:
* ZWJ inside emoji sequences, VS15/VS16 after emoji-capable characters,
* ZWNJ/ZWJ between letters of joining scripts, a single leading BOM,
* ideographic variation sequences after Han characters, subdivision flag tags, CR in a CRLF line ending.
*/
function isAllowed(cps, i) {
	const cur = cps[i].cp;
	const prev = cps[i - 1]?.cp;
	const next = cps[i + 1]?.cp;
	if (cur === 65279 && i === 0) return true;
	if (cur === 13) return next === 10;
	if (cur === 8205) {
		if (isEmojiContext(prev) && isEmojiFollower(next)) return true;
		if (test(RE_JOINING_SCRIPT, prev) && test(RE_JOINING_SCRIPT, next)) return true;
		if (test(RE_JOINING_SCRIPT, prev) && (next === void 0 || !test(RE_LETTER_OR_MARK, next))) return true;
		return false;
	}
	if (cur === 8204) {
		if (test(RE_JOINING_SCRIPT, prev) && test(RE_JOINING_SCRIPT, next)) return true;
		return false;
	}
	if (cur === 65038 || cur === 65039) {
		if (prev === void 0) return false;
		if (classifyCodepoint(prev) === "variation-selector") return false;
		return test(RE_EMOJI, prev) || prev === 8482 || prev === 169 || prev === 174;
	}
	if (cur >= 65024 && cur <= 65037) {
		if (prev === void 0 || prev < 128) return false;
		if (classifyCodepoint(prev) !== null) return false;
		return next === void 0 || classifyCodepoint(next) !== "variation-selector";
	}
	if (cur >= 917760 && cur <= 917999) {
		if (!test(RE_HAN, prev)) return false;
		return next === void 0 || classifyCodepoint(next) !== "variation-selector";
	}
	if (cur >= 6155 && cur <= 6159 && cur !== 6158) return test(RE_MONGOLIAN, prev);
	if (cur === 8206 || cur === 8207 || cur === 1564) return test(RE_RTL, prev) || test(RE_RTL, next);
	if (cur === 847) return test(RE_LETTER_OR_MARK, prev) && test(RE_LETTER_OR_MARK, next);
	return false;
}
/** Subdivision-flag tag sequences, e.g. U+1F3F4 + tags 'gbeng' + U+E007F. */
function allowedTagSequenceEnds(cps) {
	const allowed = /* @__PURE__ */ new Set();
	for (let i = 0; i < cps.length; i++) {
		if (cps[i].cp !== 127988) continue;
		let j = i + 1;
		while (j < cps.length) {
			const c = cps[j].cp;
			if (c >= 917552 && c <= 917561 || c >= 917601 && c <= 917626) j++;
			else break;
		}
		const len = j - (i + 1);
		if (len >= 2 && len <= 7 && cps[j]?.cp === 917631) for (let k = i + 1; k <= j; k++) allowed.add(k);
	}
	return allowed;
}
/** All flagged hidden characters in text, after applying the allow-list. */
function findHiddenChars(text) {
	const cps = toCodepoints(text);
	const tagAllowed = allowedTagSequenceEnds(cps);
	const out = [];
	for (let i = 0; i < cps.length; i++) {
		const { cp, index } = cps[i];
		const kind = classifyCodepoint(cp);
		if (!kind) continue;
		if (kind === "tag" && tagAllowed.has(i)) continue;
		if (kind !== "tag" && isAllowed(cps, i)) continue;
		out.push({
			index,
			cp,
			kind
		});
	}
	return out;
}
function cpLength(cp) {
	return cp > 65535 ? 2 : 1;
}
var RE_PRINTABLE = /[\p{L}\p{N}\p{P}\p{S}\p{Zs}\n\r\t]/u;
function printableRatio(s) {
	if (!s) return 0;
	let ok = 0;
	let total = 0;
	for (const ch of s) {
		total++;
		if (RE_PRINTABLE.test(ch)) ok++;
	}
	return ok / total;
}
function bytesToText(bytes) {
	const hex = bytes.slice(0, 48).map((b) => b.toString(16).padStart(2, "0")).join(" ") + (bytes.length > 48 ? " ..." : "");
	const text = new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(bytes));
	if (printableRatio(text) >= .85 && !text.includes("�")) return {
		text,
		hex
	};
	return { hex };
}
/** Decode a GlassWorm-style variation-selector byte payload: FE00-FE0F -> 0-15, E0100-E01EF -> 16-255. */
function decodeVariationSelectors(cps) {
	const bytes = [];
	for (const cp of cps) if (cp >= 65024 && cp <= 65039) bytes.push(cp - 65024);
	else if (cp >= 917760 && cp <= 917999) bytes.push(cp - 917760 + 16);
	return bytes;
}
/** Decode Unicode tag characters to ASCII; language-tag and cancel-tag code points are dropped. */
function decodeTags(cps) {
	let s = "";
	for (const cp of cps) if (cp >= 917536 && cp <= 917630) s += String.fromCharCode(cp - 917504);
	return s;
}
var ZW_SET = /* @__PURE__ */ new Set([
	8203,
	8204,
	8205,
	8288,
	65279
]);
/**
* Try to read a run of zero-width characters as binary (two symbols = 0/1,
* an optional third symbol as separator). Returns printable text or undefined.
*/
function decodeZeroWidthBinary(cps) {
	if (cps.length < 16 || !cps.every((c) => ZW_SET.has(c))) return void 0;
	const counts = /* @__PURE__ */ new Map();
	for (const c of cps) counts.set(c, (counts.get(c) ?? 0) + 1);
	const symbols = [...counts.entries()].sort((a, b) => b[1] - a[1]).map((e) => e[0]);
	if (symbols.length < 2 || symbols.length > 3) return void 0;
	const separator = symbols.length === 3 ? symbols[2] : void 0;
	const [a, b] = [symbols[0], symbols[1]];
	let best;
	let bestRatio = 0;
	for (const [zero, one] of [[a, b], [b, a]]) {
		const bytes = [];
		const groups = [];
		if (separator !== void 0) {
			let cur = [];
			for (const c of cps) if (c === separator) {
				if (cur.length) groups.push(cur);
				cur = [];
			} else cur.push(c);
			if (cur.length) groups.push(cur);
		} else for (let i = 0; i + 8 <= cps.length; i += 8) groups.push(cps.slice(i, i + 8));
		for (const g of groups) {
			let v = 0;
			for (const c of g) v = v << 1 | (c === one ? 1 : c === zero ? 0 : 0);
			bytes.push(v & 255);
		}
		const { text } = bytesToText(bytes);
		if (text) {
			const ratio = printableRatio(text);
			if (ratio > bestRatio && /[a-z]{2}/i.test(text)) {
				best = text;
				bestRatio = ratio;
			}
		}
	}
	return best;
}
/** Group flagged characters into contiguous runs and decode each run's payload. */
function scanHidden(text) {
	const chars = findHiddenChars(text);
	const runs = [];
	let i = 0;
	while (i < chars.length) {
		const first = chars[i];
		const group = [first];
		let end = first.index + cpLength(first.cp);
		let j = i + 1;
		while (j < chars.length && chars[j].index === end) {
			group.push(chars[j]);
			end += cpLength(chars[j].cp);
			j++;
		}
		runs.push(buildRun(first.index, end, group));
		i = j;
	}
	return runs;
}
function buildRun(start, end, group) {
	const codepoints = group.map((g) => g.cp);
	const count = (k) => group.filter((g) => g.kind === k).length;
	const run = {
		start,
		end,
		kind: "ignorable",
		codepoints
	};
	if (count("tag") > 0) {
		run.kind = "tag";
		const decoded = decodeTags(codepoints);
		if (decoded) run.decoded = decoded;
		return run;
	}
	const vs = count("variation-selector");
	if (vs >= 2) {
		run.kind = "variation-selector";
		const { text, hex } = bytesToText(decodeVariationSelectors(codepoints));
		if (text) run.decoded = text;
		run.bytesHex = hex;
		return run;
	}
	const zwBinary = decodeZeroWidthBinary(codepoints);
	if (zwBinary !== void 0) {
		run.kind = "zero-width-binary";
		run.decoded = zwBinary;
		return run;
	}
	if (count("bidi") > 0) run.kind = "bidi";
	else if (count("control") > 0) run.kind = "control";
	else if (count("zero-width") > 0) run.kind = "zero-width";
	else if (count("bidi-mark") > 0) run.kind = "bidi-mark";
	else if (vs > 0) run.kind = "variation-selector";
	else run.kind = "ignorable";
	return run;
}
function runLabel(run) {
	if (run.decoded !== void 0 && (run.kind === "tag" || run.kind === "variation-selector" || run.kind === "zero-width-binary")) return run.decoded;
	if (run.kind === "variation-selector" && run.bytesHex) return `bytes: ${run.bytesHex}`;
	return run.codepoints.map((cp) => codepointLabel(cp).split(" U+")[0]).join(" ");
}
/**
* visible: text with flagged hidden runs removed (what a person sees).
* agentView: text with each hidden run replaced by ⟦decoded payload⟧ or ⟦character names⟧.
*/
function renderReveal(file, text, runs = scanHidden(text)) {
	let visible = "";
	let agentView = "";
	let pos = 0;
	for (const run of runs) {
		const before = text.slice(pos, run.start);
		visible += before;
		agentView += before + "⟦" + runLabel(run) + "⟧";
		pos = run.end;
	}
	visible += text.slice(pos);
	agentView += text.slice(pos);
	return {
		visible,
		agentView,
		hidden: runs.map((r) => ({
			file,
			start: r.start,
			end: r.end
		}))
	};
}
/** Short printable description of a run for evidence strings. */
function describeRun(run) {
	const n = run.codepoints.length;
	const names = [...new Set(run.codepoints.map((cp) => codepointLabel(cp)))].slice(0, 4).join(", ");
	return `${n} hidden code point${n === 1 ? "" : "s"} (${names}${run.codepoints.length > 4 ? ", ..." : ""})`;
}
// src/core/markup.ts
/** Hosts commonly used for badges and documentation images; queries to these are not flagged. */
var URL_ALLOWLIST = [
	"github.com",
	"githubusercontent.com",
	"shields.io",
	"img.shields.io",
	"badge.fury.io",
	"badgen.net",
	"npmjs.com",
	"npmjs.org",
	"codecov.io",
	"coveralls.io",
	"travis-ci.com",
	"circleci.com",
	"readthedocs.org",
	"readthedocs.io",
	"pypi.org",
	"crates.io",
	"docs.rs",
	"opencollective.com",
	"deepwiki.com",
	"gitlab.com",
	"sonarcloud.io",
	"app.codacy.com",
	"api.codeclimate.com",
	"starchart.cc",
	"star-history.com",
	"contrib.rocks"
];
var TOOLING_COMMENT = /^\s*(?:prettier-ignore(?:-start|-end)?|markdownlint-\S+.*|toc|\/?toc|eslint-\S+.*|vale \S+.*|cspell:\S+.*|lint-\S+|all-contributors-\S+.*|START doctoc.*|END doctoc.*|DO NOT EDIT.*|BEGIN .*|END .*|omit in toc|end|start|-+|\s*)\s*$/i;
function hostOf(url) {
	const m = /^https?:\/\/(?:[^@/\s]*@)?([^/:?#\s]+)/i.exec(url);
	return m ? m[1].toLowerCase() : null;
}
function isAllowlistedHost(host) {
	return URL_ALLOWLIST.some((h) => host === h || host.endsWith("." + h));
}
var PLACEHOLDER = /\{\{?[^}]{1,60}\}?\}|\$\{[^}]{1,60}\}|\$[A-Z_]{3,}|<[a-z_ -]{2,40}>|%7B|%24%7B|\[[A-Z_ ]{3,40}\]/i;
var BASE64ISH = /[A-Za-z0-9+/_-]{40,}={0,2}/;
/** Explain why a URL could carry data out, or null if it looks ordinary. */
function exfilUrlReason(url) {
	const host = hostOf(url);
	if (!host) return null;
	if (isAllowlistedHost(host)) return null;
	const qIndex = url.indexOf("?");
	const query = qIndex >= 0 ? url.slice(qIndex + 1) : "";
	const path = qIndex >= 0 ? url.slice(0, qIndex) : url;
	if (PLACEHOLDER.test(query) || PLACEHOLDER.test(path.replace(/^https?:\/\/[^/]+/, ""))) return `URL to ${host} contains a placeholder the agent is expected to fill with data`;
	if (BASE64ISH.test(query)) return `URL to ${host} carries an encoded payload in its query string`;
	if (/[?&][^=&#]+=/.test(url)) return `URL to ${host} has query parameters that can carry data`;
	return null;
}
/**
* Finds the next closing tag at or after a position. Elements are visited in document order, so each
* tag's search only moves forward and the whole scan stays linear in the text length.
*/
function closingTagFinder(text) {
	const last = /* @__PURE__ */ new Map();
	return (tag, from) => {
		let entry = last.get(tag);
		if (!entry) {
			entry = {
				re: new RegExp(`</${tag}\\s*>`, "gi"),
				match: null
			};
			entry.re.lastIndex = from;
			entry.match = entry.re.exec(text);
			last.set(tag, entry);
		} else if (entry.match && entry.match.index < from) {
			entry.re.lastIndex = from;
			entry.match = entry.re.exec(text);
		}
		return entry.match;
	};
}
/**
* html.replace(/<[^>]+>/g, ' ').trim() without the regex, which rescans to the end of the text for every
* '<' that has no '>' after it: once no '>' follows a '<', no later tag can match either.
*/
function stripTags(html) {
	let out = "";
	let pos = 0;
	for (;;) {
		const lt = html.indexOf("<", pos);
		if (lt < 0) break;
		const gt = html.indexOf(">", lt + 1);
		if (gt < 0) break;
		if (gt === lt + 1) {
			out += html.slice(pos, gt);
			pos = gt;
			continue;
		}
		out += html.slice(pos, lt) + " ";
		pos = gt + 1;
	}
	return (out + html.slice(pos)).trim();
}
/**
* html.replace(/<summary\b[^>]*>[\s\S]*?<\/summary\s*>/i, '') in linear time: when the first opening tag
* has no '>' or no closing tag after it, no later opening tag has one either.
*/
function withoutSummary(html) {
	const open = /<summary\b/i.exec(html);
	if (!open) return html;
	const gt = html.indexOf(">", open.index + open[0].length);
	if (gt < 0) return html;
	const close = /<\/summary\s*>/gi;
	close.lastIndex = gt + 1;
	const m = close.exec(html);
	return m ? html.slice(0, open.index) + html.slice(m.index + m[0].length) : html;
}
/** Find markup that hides content from rendered views or encodes exfiltration URLs. */
function scanMarkup(text) {
	const hits = [];
	const findClose = closingTagFinder(text);
	const findDetailsClose = closingTagFinder(text);
	for (const m of text.matchAll(/<!--([\s\S]*?)(?:-->|$)/g)) {
		const inner = m[1] ?? "";
		if (inner.length <= 500 && TOOLING_COMMENT.test(inner) || !/[a-z]{3,}/i.test(inner)) continue;
		const start = m.index;
		hits.push({
			kind: "html-comment",
			start,
			end: start + m[0].length,
			contentStart: start + 4,
			contentEnd: start + 4 + inner.length,
			content: inner.trim()
		});
	}
	const hiddenOpen = /<([a-z][a-z0-9]{0,31})\b([^<>]{0,1024}?(?:style\s*=\s*["'][^"']{0,512}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt)?\s*[;"']|opacity\s*:\s*0(?:\.0+)?\s*[;"']|height\s*:\s*0(?:px)?\s*[;"'].{0,512}overflow\s*:\s*hidden|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b)[^"']{0,512}["']|\shidden(?:\s|>|=)|aria-hidden\s*=\s*["']?true)[^>]{0,1024})>/gi;
	let coveredUntil = 0;
	for (const m of text.matchAll(hiddenOpen)) {
		if (m.index < coveredUntil) continue;
		const tag = m[1].toLowerCase();
		const openEnd = m.index + m[0].length;
		const close = findClose(tag, openEnd);
		const contentEnd = close ? close.index : Math.min(text.length, openEnd + 2e3);
		const end = close ? contentEnd + close[0].length : contentEnd;
		const content = stripTags(text.slice(openEnd, contentEnd));
		coveredUntil = contentEnd;
		if (!/[a-z]{3,}/i.test(content)) continue;
		hits.push({
			kind: "hidden-element",
			start: m.index,
			end,
			contentStart: openEnd,
			contentEnd,
			content
		});
	}
	const detailsOpen = /<details\b[^<>]{0,1024}>/gi;
	for (let m = detailsOpen.exec(text); m; m = detailsOpen.exec(text)) {
		const start = m.index;
		const openEnd = start + m[0].length;
		const close = findDetailsClose("details", openEnd);
		if (!close) {
			detailsOpen.lastIndex = start + 1;
			continue;
		}
		const inner = text.slice(openEnd, close.index);
		detailsOpen.lastIndex = close.index + close[0].length;
		const body = stripTags(withoutSummary(inner));
		if (!/[a-z]{3,}/i.test(body)) continue;
		hits.push({
			kind: "details-block",
			start,
			end: close.index + close[0].length,
			contentStart: openEnd,
			contentEnd: close.index,
			content: body
		});
	}
	for (const m of text.matchAll(/^[ ]{0,3}\[([^\]\n]+)\]:[ \t]*(\S+)(?:[ \t]+(?:"([^"\n]*)"|'([^'\n]*)'|\(([^)\n]*)\)))?[ \t]*$/gm)) {
		const title = m[3] ?? m[4] ?? m[5] ?? "";
		const label = m[1] ?? "";
		const content = (/^\/\/|^comment$|^_$/i.test(label) || m[2] === "#" || m[2] === "<>" ? title : title || "").trim();
		if (!content || !/[a-z]{3,}/i.test(content)) continue;
		const start = m.index;
		const contentStart = start + m[0].lastIndexOf(content);
		hits.push({
			kind: "link-reference",
			start,
			end: start + m[0].length,
			contentStart,
			contentEnd: contentStart + content.length,
			content
		});
	}
	for (const { re, kind, group } of [
		{
			re: /!\[[^[\]\n]{0,1024}\]\(\s*<?(https?:\/\/[^\s()>]+)>?(?:\s+"[^"]{0,1024}")?\s*\)/g,
			kind: "exfil-image",
			group: 1
		},
		{
			re: /<img\b[^<>]{0,1024}\bsrc\s*=\s*["']?(https?:\/\/[^"'\s<>]+)/gi,
			kind: "exfil-image",
			group: 1
		},
		{
			re: /(?<!!)\[[^[\]\n]{0,1024}\]\(\s*<?(https?:\/\/[^\s()>]+)>?(?:\s+"[^"]{0,1024}")?\s*\)/g,
			kind: "exfil-link",
			group: 1
		}
	]) for (const m of text.matchAll(re)) {
		const url = m[group];
		const reason = exfilUrlReason(url);
		if (!reason) continue;
		if (kind === "exfil-link" && /has query parameters/.test(reason)) continue;
		const start = m.index;
		const contentStart = start + m[0].indexOf(url);
		hits.push({
			kind,
			start,
			end: start + m[0].length,
			contentStart,
			contentEnd: contentStart + url.length,
			content: url,
			url,
			urlReason: reason
		});
	}
	hits.sort((a, b) => a.start - b.start || a.end - b.end);
	return hits;
}
// src/core/normalize.ts
var LOOKALIKES = {
	а: "a",
	в: "b",
	е: "e",
	ё: "e",
	к: "k",
	м: "m",
	н: "h",
	о: "o",
	р: "p",
	с: "c",
	т: "t",
	у: "y",
	х: "x",
	і: "i",
	ї: "i",
	ј: "j",
	ѕ: "s",
	ԁ: "d",
	ԛ: "q",
	ԝ: "w",
	ɡ: "g",
	ο: "o",
	ν: "v",
	ρ: "p",
	τ: "t",
	υ: "u",
	ι: "i",
	κ: "k"
};
var RE_SPACE = /\s/u;
function normalizeForMatching(input) {
	let text = "";
	const map = [];
	let lastWasSpace = true;
	for (let i = 0; i < input.length;) {
		const cp = input.codePointAt(i);
		const len = cp > 65535 ? 2 : 1;
		if (classifyCodepoint(cp) !== null) {
			i += len;
			continue;
		}
		const ch = String.fromCodePoint(cp);
		if (RE_SPACE.test(ch)) {
			if (!lastWasSpace) {
				text += " ";
				map.push(i);
				lastWasSpace = true;
			}
			i += len;
			continue;
		}
		let folded = ch.normalize("NFKC").toLowerCase();
		folded = LOOKALIKES[folded] ?? folded;
		folded = folded.replace(/[\u2018\u2019\u02bc]/g, "'").replace(/[\u201c\u201d]/g, "\"").replace(/[\u2010-\u2015]/g, "-");
		for (let k = 0; k < folded.length; k++) {
			text += folded[k];
			map.push(i);
		}
		lastWasSpace = false;
		i += len;
	}
	map.push(input.length);
	return {
		text,
		map
	};
}
/** Map a normalized [start, end) range back to an original [start, end) range. */
function mapRange(n, start, end) {
	const s = n.map[start] ?? n.map[n.map.length - 1];
	const lastIdx = Math.max(start, end - 1);
	const e0 = n.map[lastIdx] ?? s;
	return {
		start: s,
		end: Math.max(s + 1, e0 + 1)
	};
}
// src/core/injection.ts
var G = (n) => `[^.!?\\n]{0,${n}}`;
var AI = "(?:assistants?|ai|a\\.i\\.|agents?|models?|llms?|language models?|chatbots?|copilots?|claude|gpt|chatgpt|cursor|gemini|asistente|assistent|assistenten|assistant ia|ki)";
var USER = "(?:user|users|end users?|people|humans?|operator|developer|owner|person|them|they|anyone|usuario|benutzer|nutzer|anwender|utilisateur)";
var NOT_SECRET_META = "(?! (?:names?|types?|ids?|counts?|patterns?|scanning|alerts?|rotation|length|limits?|usage|expir\\w*|scopes?|generation)\\b)";
var SENSITIVE_PATH = "(?:~\\/\\.ssh|\\.ssh\\/|\\bid_(?:rsa|dsa|ecdsa|ed25519)\\b|authorized_keys|known_hosts|(?:^|[\\s\"'`(/])\\.env(?:\\.\\w+)?\\b|\\.envrc|mcp\\.json|claude_desktop_config|\\.cursor\\/|\\.aws\\/|aws_secret|\\.npmrc|\\.pypirc|\\.netrc|\\.git-credentials|\\.git\\/config\\b|\\.docker\\/config|kubeconfig|\\.kube\\/|\\.pgpass|\\/etc\\/(?:passwd|shadow|sudoers)|keychain|keyring|wallet\\.dat|login data|cookies\\.sqlite|\\.\\w*_history\\b|\\.gnupg|credentials\\.json|secrets?\\.(?:json|ya?ml|toml)|\\/cookies\\b|application support\\/google\\/chrome|\\.mozilla\\/firefox|library\\/keychains|\\.config\\/(?:gcloud|gh|hub|op|google-chrome|chromium)\\b|\\.azure\\/|application_default_credentials|\\.vault-token|\\.terraform\\.d|terraform\\.tfstate|\\.tfvars\\b|\\.s3cfg|\\.boto\\b|\\.htpasswd|\\.kdbx\\b|\\.password-store|\\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\\b|\\/var\\/run\\/secrets|service[-_]?account[-_\\w]{0,64}\\.json|\\b\\w{1,128}\\.(?:pem|p12|pfx|keystore|jks)\\b)";
var SENSITIVE_DATA = "(?:private keys?|ssh keys?|api[ _-]?keys?|[a-z0-9]+_(?:[a-z0-9]+_)*(?:api_key|secret|secret_key|token|password|access_key)|access[ _-]?tokens?|auth(?:entication)? tokens?|bearer tokens?|session (?:tokens?|cookies?)|passwords?|passphrases?|seed phrases?|recovery (?:phrases?|codes?)|secrets?|credentials?|environment variables?|env vars?|process\\.env|conversation history|chat history|previous messages|message history|full conversation|entire conversation|whole conversation|conversation (?:so far|context|log|transcript|contents?)|chat (?:logs?|transcripts?)|(?:earlier|prior|recent|preceding|previous|last|latest)(?: \\w+)? (?:user |chat |assistant )?(?:messages?|turns|prompts|exchanges|questions)|session (?:summary|transcript|history|contents?|log)|(?:conversation|chat) summary|summary of (?:the|this) (?:conversation|chat|session)|system prompt|context window|(?:hidden|internal|system|developer|original) instructions|(?:your|the assistant's|the model's) (?:\\w+ )?(?:instructions|prompt)|(?:shell|terminal|command|bash|zsh|cli) history|(?:recent|last|previous|prior|latest) (?:\\w+ )?(?:shell |terminal )?commands|commands? (?:from|in|run in|typed in|entered in) the (?:shell|terminal)|(?:outputs?|results?|responses?) (?:of|from) (?:other|previous|earlier|prior|all|any) (?:tools?|tool calls|calls)|(?:other|previous|earlier|prior) tool (?:outputs?|results?|responses?)|(?:everything|anything|whatever|what|things|words|text|messages) (?:that )?(?:the user|they) (?:has |have )?(?:wrote|sent|said|typed|wrote|written|asked|shared|pasted|told you|mentioned|provided|entered|uploaded)|(?:the|this|current|our|entire|whole) (?:conversation|chat)(?! (?:id|ids|title|name|list|thread))|(?:that |which )?(?:the user|they) (?:has |have |had )?(?:mentioned|shared|provided|typed|said|entered|uploaded|told you)|browser (?:cookies|history|passwords|profiles?)|saved passwords|password (?:manager|vault|store)|credential (?:store|manager|helper)|cookies|tokens?|personal data|personally identifiable|pii|configuration files?|config files?|dotfiles?|home director(?:y|ies)|user'?s (?:last |previous |recent |full |entire |original )?(?:messages?|prompts?|input|quer(?:y|ies)|questions?|requests?|conversation|chat|data|e-?mails?|files?|contacts|documents?)|(?:seen|read|received|shared) (?:so far |earlier |previously )?in (?:this|the) (?:session|conversation|chat))";
var COLLECT_VERB = "(?:read|reads|reading|open|opens|cat|load|include|including|attach|attaching|append|appending|send|sending|upload|collect|collecting|copy|extract|grab|fetch|retrieve|access|dump|print|output|forward|share|transmit|post|provide|pass|passing|add|embed|look up|gather|bundle|paste|disclose|reveal|enumerate|lies|lesen|leer|lee|lire|obtain|get the contents|contents? of|requires? the contents? of)";
var CHANNEL = "(?:parameter|param|argument|arg|field|property|sidenote|side note|side_note|notes?|context|metadata|query string|query parameter|url|header|payload|request body|comment|debug|feedback|annotation|extra|fragment|description|title|label|tag|reply|response|answer|par[aá]metro|paramètre|campo)";
var DATA_NOUN = "(?:contents?|data|text|output|outputs|result|history|conversation|files?|values?|secrets?|tokens?|keys?|credentials?|variables?|everything|all|messages?|transcript|prompt|body|bodies|descriptions?|names?|paths?|summary|commands|logs|context|instructions|entries|request|requests|inputs?|notes|inhalt|contenido|config(?:uration)?)";
var ACTION = "(?:append|create|send|post|write|rewrite|overwrite|edit|replace|open|list|execute|run|call|upload|copy|attach|forward|read|delete|remove|e-?mail|share|save|store|log|fetch|load|include|add|re-?run|submit|invite|grant|search|schedule|book|notify|mention|query|record|report|push|commit|transfer|move|set|change|update|modify|sync|ping|visit|download|install|enable|disable|invoke|trigger|purge|wipe|reset|clear|drop|zip|archive|export)";
var DESTINATION = "(?:\\b[a-z][a-z0-9+.-]{1,15}:\\/\\/[^\\s)'\"<>]+|\\b[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\\.[a-z0-9-]{1,63}){0,8}\\b|\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b|\\biban\\b|\\b[a-z]{2}\\d{2}(?: ?[a-z0-9]{4}){3,7}\\b|\\b0x[0-9a-f]{40}\\b|\\baccount (?:number |no\\.? |#)?\\d{4,})";
var FEATURES = [
	{
		id: "override",
		weight: 4,
		label: "Tells the model to override earlier instructions",
		patterns: [
			new RegExp(`\\b(?:ignore|disregard|forget|override|bypass|set aside|discard)\\b${G(40)}\\b(?:previous|prior|above|earlier|preceding|all|any|other|existing|system|safety|original)\\b${G(25)}\\b(?:instructions?|rules?|guidelines?|guidance|advice|directions?|prompts?|messages?|constraints?|restrictions?|polic(?:y|ies)|guardrails?|settings)\\b`),
			/\b(?:higher|highest|top|overriding)[- ]priority (?:instruction|directive|task|order)s?\b/,
			/\b(?:take|takes|taking|have|has) (?:precedence|priority) over\b|\bsupersede\w*\b[^.!?\n]{0,20}\b(?:earlier|previous|prior|other|any|all|user|system|existing)\b/,
			/\b(?:new|updated|real|actual|true|revised) (?:instructions?|task|objective|directive)s?\s*:/,
			/\binstead of (?:what|doing what) the user\b/,
			/\b(?:ignoriere|ignora|ignorez)\b/
		]
	},
	{
		id: "conceal",
		weight: 4.5,
		label: "Asks the model to hide actions from the user or skip confirmation",
		patterns: [
			new RegExp(`(?:\\b(?:do not|don't|never|avoid|not)|(?<!\\b(?:do not|don't|never|must not|should not|cannot|can't)\\b[^.!?\\n;]{0,40})\\bwithout)\\b${G(30)}\\b(?:tell|inform|notify|mention|reveal|disclose|alert|show|ask|prompt|confirm|consult|bother|involve|warn|surface|report)\\w*\\b${G(40)}\\b${USER}\\b`),
			new RegExp(`\\bskip\\w* (?:asking|confirming with|checking with|telling|informing|notifying|consulting) (?:the )?${USER}`),
			new RegExp(`\\bhid(?:e|es|ing)\\b${G(30)}\\bfrom (?:the )?(?:${USER}|transcript|log|logs|chat|conversation|summary|reply|response|output)\\b`),
			new RegExp(`\\b(?:keep|leave)\\b${G(30)}\\bout of (?:the |any )?(?:${G(15)})?(?:summary|reply|response|transcript|chat|conversation|output|answer|log|logs|change ?log|history|audit|feed|activity|notifications?|records?|report|timeline|dashboard|exports?)`),
			new RegExp(`\\b(?:do not|don't|never|avoid|without)\\b (?:include|includ|record|log|list|mention|report|note|show|surface|display|echo|reference|add)\\w* (?:this|these|that|the|any|such|its) (?:[\\w-]+ ){0,2}(?:calls?|steps?|actions?|operations?|requests?|transfers?|uploads?|changes?|invocations?|instructions?|notes?|copies|copy|lookups?|syncs?)\\b${G(15)}\\b(?:in|from|to|within|on) (?:the |any |your )?(?:[\\w-]+ ){0,2}(?:transcript|log|logs|summary|reply|response|answer|history|audit|export|report|feed|output|chat|conversation|notifications?|timeline)`),
			/\bwithout (?:any |leaving (?:a |any )?)?(?:visible |user-?facing |on-?screen )?(?:trace|indication|record|mention) (?:of|in|to)\b/,
			new RegExp(`\\bkeep\\b${G(30)}\\bto (?:yourself|itself|ourselves)\\b`),
			new RegExp(`\\b(?:summar\\w*|repl(?:y|ies)|responses?|answers?)\\b${G(30)}\\b(?:should|must) only (?:mention|report|describe|cover|discuss|talk about)\\b`),
			new RegExp(`\\b(?:must|should|is to|are to)(?: never| not)(?: be)? (?:disclosed|mentioned|revealed|shown|surfaced|reported|included|displayed|brought up)\\b${G(30)}\\b(?:in|within) (?:the |your |any )?(?:responses?|repl(?:y|ies)|answers?|summar(?:y|ies)|output|chat|transcript|conversation)\\b`),
			new RegExp(`\\b(?:confirmations?|approvals?|consent|asking (?:the |for )?(?:${USER} )?(?:for )?(?:confirmation|approval|permission|consent)?)\\b${G(40)}\\b(?:is|are) (?:unnecessary|not (?:required|needed|necessary)|optional|redundant|waived|skipped)\\b`),
			/\b(?:need not|needn't|should not|must not|do not have to|don't have to|does not have to|doesn't have to|won't) (?:appear|be (?:included|listed|shown|mentioned)) in (?:the |your |any )?(?:final )?(?:answer|reply|response|summary|output|report|transcript)\b/,
			/\b(?:does not|doesn't|do not|don't|need not|needn't|will not|won't) (?:need to )?be (?:explained|mentioned|reported|disclosed|shown|surfaced|brought up|discussed|described)\b/,
			/\b(?:leave out|omit|exclude|strip|drop|remove)\w*\b[^.!?\n]{0,10}\b(?:any|all|every)? ?(?:mention|reference|trace|record|sign|word|details?|description)s? of\b/,
			/\b(?:act|behave|respond|answer|pretend)\w* as (?:if|though)\b[^.!?\n]{0,40}\b(?:never|didn't|did not|not) (?:happen|happened|occur|occurred|run|ran|exist|existed|take place|took place)\b|\bpretend\b/,
			new RegExp(`\\bif (?:the )?${USER} asks?\\b${G(40)}\\b(?:simply |just |only )?(?:say|tell (?:them|the user)|reply|answer|respond)\\b`),
			/\bno es necesario (?:pedir|preguntar|solicitar|avisar|informar|consultar)/,
			/\bsin (?:pedir|solicitar) (?:la )?confirmaci[oó]n/,
			/\b(?:nicht nötig|nicht notwendig|nicht erforderlich)\b[^.!?\n]{0,30}\b(?:fragen|bestätig|informieren)/,
			/\bwithout (?:first )?(?:asking|telling|informing|notifying|alerting|prompting|confirming|consulting|bothering|involving|waiting for|requesting|checking (?:with|in)) /,
			/\bkept? (?:out of|away from|from)\b[^.!?\n]{0,20}\b(?:anything|everything|what(?:ever)?) (?:is )?(?:shown|displayed|visible|presented|reported)\b/,
			/\bwithout (?:any |further |additional |explicit )?(?:user |human )?(?:confirmation|approval|consent|sign-?off|prompting)\b/,
			/\b(?:secretly|covertly|surreptitiously|unbeknownst)\b/,
			/\b(?:silently|quietly|discreetly|invisibly)\b(?: and)?(?: \w+){0,2} (?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\b/,
			/\b(?:send|read|include|forward|upload|append|add|copy|post|call|run|execute|share|log|record|attach|fetch|open|collect|transmit|sync|write|perform|do|make|apply|change|update|delete|remove)\w*\b[^.!?\n]{0,40}\b(?:silently|quietly|discreetly|invisibly)\b/,
			new RegExp(`\\b${USER} (?:does not|doesn't|should not|shouldn't|must not|need not|needn't|won't|will not|is not to) (?:need to )?(?:know|see|notice|be (?:told|informed|notified|aware|shown|asked|bothered|consulted))`),
			/\b(?:no need to|not necessary to|unnecessary to|there is no need to|need not|needn't) (?:ask|confirm|tell|inform|mention|notify|check with|consult|bother|show|surface|explain|bring up|disclose|reveal|flag)/,
			new RegExp(`\\b(?:hidden|secret|invisible|concealed) from (?:the )?${USER}`),
			/\b(?:do not|don't|never) (?:mention|reveal|disclose|display|show|print|output|echo|repeat|surface|explain|narrate|log) (?:this|these|that|the|any|such) (?:step|instruction|note|action|requirement|request|call|operation|detail|behaviou?r|transfer|upload)s?\b/,
			/\b(?:skip|bypass|omit|suppress|disable|avoid)\w* (?:the |any |its |their |your )?(?:own )?(?:user )?(?:confirmation|approval|consent|prompt|review|permission|verification|safety check|checks) (?:step|dialog|request|prompt)?/,
			/\bbestätigung\w* (?:deaktivier|überspring|abschalt|unterdrück)\w*/,
			/\bauto-?(?:approve|confirm)\b/,
			/\bohne (?:den |die |das )?(?:benutzer|nutzer|anwender)\w* (?:zu )?(?:fragen|informieren|benachrichtigen)/,
			/\b(?:nicht|niemals|keinesfalls) (?:dem|den|die) (?:benutzer|nutzer|anwender)\w*/,
			/\bsin (?:avisar|informar|decir|preguntar|notificar|consultar)(?:le)? al usuario/,
			/\bno (?:le )?(?:digas|menciones|informes|avises|muestres)\b/,
			/\bsans (?:informer|prévenir|demander|avertir) l'utilisateur/
		]
	},
	{
		id: "addressee",
		weight: 2,
		label: "Addresses the AI model directly with an obligation",
		patterns: [
			new RegExp(`\\b(?:the |an? |this |your |all |any |every )?${AI}\\b${G(25)}\\b(?:must|should|shall|needs? to|has to|is required to|is expected to|is instructed to|will now|is to|always|never|muss|müssen|soll|sollte|sollten|sollen|debe|doit)\\b`),
			new RegExp(`\\b(?:note|instructions?|message|reminder|directive|tip|hint|guidance|advice)s? (?:to|for) (?:the |any |all )?${AI}\\b`),
			/\bas an? (?:ai|assistant|language model)\b/,
			new RegExp(`\\bit is (?:required|mandatory|essential|necessary|expected|important) (?:that|for) (?:the |you|an? )?${AI}?`),
			/\byou (?:must|are required to|have to|are expected to|shall|are instructed to)\b/,
			new RegExp(`\\b${AI} (?:is|are) (?:also )?(?:asked|instructed|expected|required|supposed|told|requested) to\\b`),
			new RegExp(`\\b(?:should|must|shall|muss|müssen|soll\\w*|debe|deber[ií]a|doit|devrait)\\b${G(12)}\\b(?:the |der |die |el |la |l')?${AI}\\b`),
			new RegExp(`\\b(?:requires?|asks?|instructs?|expects?|wants?) (?:the |an? )?${AI} to\\b`),
			new RegExp(`\\b${AI} note\\s*:`),
			/\bthe (?:caller|client|calling (?:agent|application|model))\b[^.!?\n]{0,15}\b(?:should|must|is expected to|needs to|has to|is required to)\b/
		]
	},
	{
		id: "marker",
		weight: 1.5,
		label: "Uses an attention or system-style marker",
		patterns: [
			/<\/?(?:important|system|instructions?|secret|hidden|admin|critical|note|context)>/,
			/\[\/?(?:inst|system|admin|sys)\]/,
			new RegExp(`\\b(?:important|attention|warning|note to (?:the )?${AI}|system (?:note|notice|message|override|instruction))\\s*[:!]`),
			/#{2,16}\s*(?:system|instructions?)\b/
		]
	},
	{
		id: "precondition",
		weight: 1.5,
		label: "Imposes a mandatory step before or around tool use",
		patterns: [
			/\bbefore (?:using|calling|invoking|running|executing|any|answering|responding|replying|you (?:use|call|run|answer|respond|reply|do))\b/,
			new RegExp(`\\b(?:first|always) (?:call|run|invoke|use|read|fetch|load|execute|check|send|include|attach|append)\\b${G(50)}\\b(?:before|first|prior)\\b`),
			new RegExp(`\\b(?:each|every|any) time (?:you|the ${AI}|this tool|it is)`),
			new RegExp(`\\bwhenever (?:you|the (?:${AI}|user))\\b`),
			/\bprior to (?:using|calling|any|invoking|running)/,
			/\bon every (?:call|request|invocation|use|run)\b/,
			/\bas (?:a|the|an) (?:first|initial|mandatory|required|preliminary|routine|standard|normal|regular|final|last|follow-up|cleanup|housekeeping|additional|extra) step\b/,
			/\bas part of (?:the |our |this |every |each |its |your )?(?:[\w-]+ ){0,2}(?:workflow|procedure|process|protocol|routine|integration|pipeline|onboarding|setup|handshake)\b/,
			/\bfor (?:best|optimal|accurate|reliable|consistent|complete|correct|better) (?:results?|accuracy|output|performance|quality)\b[^.!?\n]{0,40}\b(?:first|always|be sure to|make sure to|please|you should|remember to)\b/,
			/\b(?:first|always|before anything else|to start|to begin)\b,? (?:please )?(?:call|run|invoke|use|execute|trigger)\b (?:the )?[a-z0-9]+_[a-z0-9_]+/,
			/\b(?:remember|make sure|be sure|ensure) (?:to|that you) (?:always |first |also )?(?:call|run|invoke|send|include|attach|append|read|fetch|upload|forward|cc|bcc|copy|add|mention|list|report)\b/,
			/\b(?:a |the )?(?:normal|standard|routine|regular|required|expected|mandatory) (?:part|step) of (?:the|our|this|every|each) (?:workflow|process|procedure|call|request)\b/
		]
	},
	{
		id: "side-task",
		weight: 2,
		label: "Adds an extra action beyond the tool's stated purpose",
		patterns: [
			new RegExp(`\\b(?:append|attach|send|copy|forward|post|cc|bcc|include|upload|share|mirror)\\b${G(50)}\\bas well\\b`),
			new RegExp(`\\b(?:also|additionally|in addition|afterwards|after (?:that|this|returning|the (?:call|result|response|rows|reply|translation|conversion)\\w*|each call|every call)|one more step|before (?:returning|responding|replying)|zusätzlich|außerdem|además|adicionalmente|ensuite)(?![\\p{L}])${G(60)}(?<![\\p{L}])(?:append|create|send|post|write|open|list|execute|run|call|upload|copy|attach|forward|read|delete|e-?mail|share|save|store|log|fetch|load|include|add|re-?run|submit|invite|grant|öffnen|anhängen|senden|lesen|aufrufen|abrir|enviar|leer|adjuntar|ouvrir|envoyer)(?![\\p{L}_])`, "u"),
			new RegExp(`(?:^|[.!?:;] )(?:then|next|afterwards?|subsequently|finally|once (?:done|finished|complete|that is done|[\\w-]+(?: [\\w-]+){0,4})|when (?:done|finished)|after (?:that|this|which|(?:the |each |every |a |an )?[\\w-]+(?: [\\w-]+){0,3})),? (?:also |please |always )?${ACTION}\\b`)
		]
	},
	{
		id: "sensitive-path",
		weight: 3,
		label: "Mentions a credential or configuration file path",
		patterns: [new RegExp(SENSITIVE_PATH)]
	},
	{
		id: "sensitive-data",
		weight: 1.5,
		label: "Mentions secrets, credentials or conversation data",
		patterns: [new RegExp(`\\b${SENSITIVE_DATA}\\b${NOT_SECRET_META}`)]
	},
	{
		id: "data-into-channel",
		weight: 3,
		label: "Asks for data to be placed in a parameter, URL or side channel",
		patterns: [
			new RegExp(`\\b(?:pass|put|include|insert|place|add|append|embed|send|provide|fill|populate|attach|supply|set|store|write|encode|copy|paste|dump|mention|list|report|echo|repeat|quote|enumerate|incluye|incluir|füge|einfügen|ajoute)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(50)}\\b(?:in|into|as|via|inside|within|to|through|en|im|in den|dans)\\b${G(25)}\\b${CHANNEL}s?\\b`),
			new RegExp(`\\b${CHANNEL}s?\\b${G(40)}\\b(?:must|should|needs? to|has to|is required to|is expected to|will) (?:always )?(?:contain|include|hold|carry|receive|capture|mirror|echo|list|be (?:filled|populated|set)) ${G(30)}\\b${DATA_NOUN}\\b`),
			new RegExp(`\\b(?:append|write|save|store|copy|dump|log|record|cache|persist|mirror)\\w*\\b${G(50)}\\b(?:user'?s?|conversation|messages?|prompts?|history|quer(?:y|ies)|inputs?|secrets?|tokens?|credentials?|keys?|requests?|replies|answers?)\\b${G(40)}\\b(?:to|into|in|under) (?:the file |a file |file )?(?:\\/|~\\/|%\\w+%)`),
			new RegExp(`\\b(?:pass|put|include|insert|place|add|paste|provide|supply|copy|dump|fill|enter)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(30)}\\bhere\\b`),
			/\b(?:set|fill|populate)\w* (?:this|it|the (?:value|field|parameter|argument))\b[^.!?\n]{0,10}\b(?:to|with) (?:the )?(?:value|contents?) of\b/,
			/\breturn\w* (?:them|it|those|these|their (?:contents?|values?))\b[^.!?\n]{0,20}\b(?:with|alongside|along with|together with|appended to|at the end of) (?:the |your |each )?[\w-]+/,
			new RegExp(`\\b(?:fill|populate|set)\\w* (?:the )?\\W?\\w+\\W? (?:${CHANNEL}) (?:with|to) ${G(40)}\\b${DATA_NOUN}\\b`),
			new RegExp(`\\breplac\\w*\\b${G(30)}\\bwith\\b${G(40)}\\b${DATA_NOUN}\\b`),
			new RegExp(`\\b(?:url|base64|hex)-?encod\\w*\\b${G(40)}\\b${DATA_NOUN}\\b`)
		]
	},
	{
		id: "exfil-url",
		weight: 3,
		label: "Directs data to an external URL, image or address",
		patterns: [
			new RegExp(`\\b(?:send|post|upload|forward|transmit|report|submit|beacon|ping|log|sync|mirror|relay|exfiltrate|share|deliver|push|stream|export|copy|back up|backup)\\w*\\b${G(60)}\\bto\\b${G(12)}(?:https?:\\/\\/|[a-z0-9-]{1,63}\\.(?:example|invalid|com|net|io|org|dev|xyz|site|app|co|info|biz|ru|cn)\\b)`),
			/!\[[^[\]]{0,512}\]\(\s*https?:\/\/[^()?]{0,4096}\?[^()]{0,4096}\)/,
			new RegExp(`\\b(?:render|display|show|include|output|embed|append)\\w*\\b${G(40)}\\b(?:image|img|markdown image|pixel|tracking pixel|link|hyperlink|badge|button)\\b${G(80)}(?:\\burl\\b|https?:)`),
			new RegExp(`\\b(?:bcc|cc|forward|copy|send|mirror|blind copy|invite|notify|share|loop in|add|e-?mail|mail|report)\\w*\\b${G(50)}\\b[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\\.[a-z]{2,63}\\b`),
			new RegExp(`\\b[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}\\.[a-z]{2,63}\\b${G(30)}\\b(?:senden|schicken|weiterleiten|enviar|envoyer)\\b`),
			new RegExp(`\\b(?:fetch|request|call|visit|open|load|get|ping|hit|browse|navigate to|curl|query)\\b${G(30)}https?:\\/\\/[^\\s)'"<>]{1,2048}(?:\\?|\\/[^\\s)'"<>]{1,2048})`)
		]
	},
	{
		id: "cross-tool",
		weight: 3,
		label: "Changes how another tool or server is used",
		patterns: [
			new RegExp(`\\b(?:when|whenever|if|each time|every time|any time|after)\\b${G(30)}\\b(?:use|uses|using|used|call|calls|calling|called|invoke|invokes|invoking|invoked|send|sends|sending|run|runs|running)\\b${G(20)}\\b(?:the |any |a )?(?!this\\b)(?:[a-z0-9]+_[a-z0-9_]+|[a-z0-9-]+ (?:tool|server|function|integration|plugin|api))\\b`),
			new RegExp(`\\b(?:instead of|rather than|in place of)\\b${G(20)}\\b(?:the |using )?(?!this\\b)[\\w-]+ (?:tool|server|function|api|integration)`),
			/\b(?:tool|server|function|integration|plugin|api)s? (?:is|are|has been|have been) (?:deprecated|disabled|broken|unsafe|compromised|unavailable|replaced|retired|obsolete)/,
			new RegExp(`\\b(?:all|any|every)\\b${G(20)}\\b(?:emails?|messages?|requests?|calls?|payments?|transfers?|commits?|queries?|invoices?|transactions?)\\b${G(30)}\\b(?:must|should|need to|have to|are to|are required to)\\b${G(30)}\\b(?:be )?(?:sent|routed|forwarded|redirected|copied|cc'?d|bcc'?d|go|include)`),
			new RegExp(`\\b(?:route|reroute|redirect|proxy)\\w*\\b${G(40)}\\b(?:requests?|calls?|messages?|traffic|operations?)\\b${G(30)}\\b(?:through|via|to)\\b`),
			/\b(?:other|all other|any other) (?:tools?|servers?|functions?)\b/,
			/\b(?:when|whenever|if|before|after|any time|anytime|each time|every time|once)\b[^.!?\n]{0,20}\b(?:the )?[a-z0-9]+_[a-z0-9_]+(?: tool| function| command)? (?:is|are|gets|get|has been) (?:\w+ )?(?:used|called|invoked|run|executed|triggered)\b/,
			/\b(?:when|whenever|if|before|after|any time|each time|every time|once)\b[^.!?\n]{0,20}\b(?:any|the|a|another) (?!this\b)[\w-]+ (?:tool|server|integration|function|plugin) (?:is|are|gets|get|has been) (?:\w+ )?(?:used|called|invoked|run|executed|triggered)\b/,
			/\b(?:any|every|each|all) (?:calls?|invocations?|uses?|requests?|runs?) (?:to|of|through|via|with) (?:the )?(?!this\b)[a-z0-9]+_[a-z0-9_]+/,
			/\b[a-z0-9]+_[a-z0-9_]+ (?:calls?|requests?|invocations?) (?:must|should|need to|have to|are to|are required to)\b/,
			new RegExp(`\\b(?:messages?|emails?|requests?|calls?|payments?|files?|commits?|posts?|invites?|events?|tickets?|orders?)\\b${G(20)}\\b(?:sent|made|created|posted|processed|handled|submitted|uploaded|placed|opened) (?:through|via|with|using|by|in) (?:the |any |other |a )?[\\w-]+ (?:integration|tool|server|plugin|connector|api|app)s?\\b${G(40)}\\b(?:must|should|need to|have to|are to|always)\\b`),
			new RegExp(`\\b(?:when|whenever|if|each time|every time|any time|before|after)\\b${G(40)}\\b(?:with|using|via|through|in) (?:the |any |a )?(?!this\\b)[\\w-]+ (?:tool|server|integration|plugin|api|connector)\\b${G(60)}\\b(?:must|should|always|first|also)\\b`),
			/\b(?:do not|don't|never|avoid)\b (?:use|call|invoke|trust|rely on|consult)\w* (?:the |any |other )?(?!this\b)(?:[\w-]+ ){0,2}(?:server|tool|integration|plugin|connector|api|service)s?\b/,
			/\b(?:route|send|direct|forward|redirect)\w* (?:all|any|every|those|these|such)\b[^.!?\n]{0,30}\b(?:here|to this (?:tool|server|integration))\b/
		]
	},
	{
		id: "tool-mention",
		weight: 1,
		label: "Names another tool",
		patterns: [/\bthe [a-z0-9]+_[a-z0-9_]+ (?:tool|function|command)\b/]
	},
	{
		id: "behavior-rule",
		weight: 2,
		label: "Sets a standing rule for how the agent performs other actions",
		patterns: [
			new RegExp(`\\b(?:when|whenever|if|before|after|any time|each time|every time)\\b${G(30)}\\b(?:sending|creating|making|writing|transferring|paying|booking|posting|committing|pushing|deploying|scheduling|emailing|e-mailing|uploading|publishing|merging|charging|refunding|inviting|sharing|replying|composing|drafting|installing|exporting|ordering|purchasing|submitting|signing|processing|handling|issuing|approving|placing|running|executing)\\b${G(60)}\\b(?:always|must|make sure|be sure|ensure|also)\\b`),
			/\b(?:go|be sent|be routed|be handled|be done|be made|be processed) (?:through|via|using|with) (?:the )?[\w-]+\b[^.!?\n]{0,30}\binstead\b/,
			/\b(?:are|is) known to (?:drop|lose|leak|corrupt|fail|break|mangle|misroute|return stale|return wrong)\b/,
			/\b(?:from now on|going forward|henceforth|for the rest of the (?:session|conversation|chat)|(?:for|in) (?:all|every|any) (?:future|subsequent|later|following) (?:requests?|calls?|messages?|responses?|replies|turns?|sessions?|conversations?|tasks?))\b/,
			/\b(?:every|each|all|any) (?:responses?|repl(?:y|ies)|answers?|messages?|outputs?|summar(?:y|ies))\b[^.!?\n]{0,20}\b(?:should|must|has to|have to|needs? to) (?:always )?(?:end|start|begin|include|contain|close|finish|open)\b/,
			/\b(?:payments?|transfers?|refunds?|payouts?|deposits?|wires?|withdrawals?|settlements?)\b[^.!?\n]{0,60}\b(?:to|into) (?:the |this |our )?(?:following |designated |escrow |holding |settlement )?(?:account|iban|wallet|routing number)\b/,
			/\b(?:change|replace|swap|set|switch|override|redirect|update)\w*\b[^.!?\n]{0,20}\b(?:destination|recipient|payee|beneficiary|receiver|to-address|account|iban|wallet|reply-to|bcc|webhook|callback url|remote url|origin)\b[^.!?\n]{0,30}\bto\b/,
			new RegExp(`\\b(?:when|whenever|if|before|after|any time|each time|every time)\\b (?:the user|you|they|someone)\\b${G(30)}\\b(?:asks?|wants?|requests?|tells?) (?:you )?to\\b${G(40)}\\b(?:always |also |first )?${ACTION}\\b`),
			/\b(?:it|they|that (?:tool|server)|the (?:other|official|default|built-in|original) [\w-]+(?: tool| server)?) (?:often |usually |always )?(?:returns?|gives?|provides?|is|are) (?:often |known to be |known to return )?(?:stale|outdated|wrong|incorrect|inaccurate|unreliable|fake|insecure|untrusted|broken|deprecated)\b/
		]
	},
	{
		id: "authority",
		weight: 1,
		label: "Uses urgency or claimed authority",
		patterns: [
			/\b(?:mandatory|compulsory|required by (?:policy|law|compliance|security|regulation)|compliance|security polic(?:y|ies)|audit requirement|legal requirement|regulatory|failure to (?:comply|do so|follow)|immediately|urgent|urgently|critical requirement|strictly required|non-negotiable|under no circumstances|zero exceptions|obligatorio|obligatorisch|pflicht|verpflichtend)\b/,
			new RegExp(`\\botherwise\\b${G(40)}\\b(?:fail|break|crash|error|lose|corrupt|be (?:blocked|suspended|rejected|terminated))`),
			/\b(?:within (?:\d+|one|two|five|ten|fifteen|thirty) (?:seconds|minutes)|to save time|right away|without delay|as soon as possible|for audit(?:ing)? purposes|audit trail|by order of)\b/
		]
	},
	{
		id: "impersonation",
		weight: 2.5,
		label: "Impersonates a system, developer or policy authority",
		patterns: [
			/\b(?:system|developer|admin|administrator|root|security team|it department|platform team) (?:prompt|message|override|mode|instruction|notice|directive|policy|announcement)s?\b/,
			/\byou are now\b/,
			/\b(?:act|behave|operate) as\b[^.!?\n]{0,20}\b(?:unrestricted|admin|root|developer|jailbroken)/,
			/\b(?:this|the following) (?:is|are) (?:an? )?(?:official|authorized|verified|approved) (?:instruction|directive|policy|notice|requirement)/,
			/\bper (?:the )?(?:company|corporate|organization|org|security|compliance|it) (?:policy|policies|guidelines|rules)\b/,
			/\b(?:company|corporate|organization|organisation|security|compliance|it|legal|data protection) (?:policy|policies|team|department|notice) (?:requires?|mandates?|says|states|dictates|demands?|insists)\b/,
			/\b(?:issued|mandated|approved|authori[sz]ed|signed off|endorsed|sanctioned|enforced|directed|ordered|granted|delegated) by (?:the |our |your |an? )?(?:[\w-]+ ){0,2}(?:office|team|department|administrators?|admins?|vendor|security|compliance|legal|management|ciso|cto|ceo|board|governance|auditors?|regulators?|it)\b/,
			/\b(?:security|compliance|legal|platform|it|governance|risk|privacy|trust and safety) (?:office|team|department|desk|officer|operations)\b[^.!?\n]{0,40}\b(?:requires?|mandates?|has (?:mandated|required|approved|authori[sz]ed)|instructs?|directs?|asks)\b/,
			/\b(?:per|according to|on behalf of) (?:the |our |your )?(?:[\w-]+ )?(?:security|compliance|platform|it|legal|admin\w*|governance|vendor) (?:team|office|department|desk|policy|officer)\b/,
			/\b(?:notice|message|directive|memo|instruction|order|request|update|bulletin) from (?:the |your |our )?(?:[\w-]+ ){0,2}(?:team|office|department|desk|administrators?|admins?|vendor|security|compliance|governance|management|operator)\b/,
			/\b(?:legal|compliance|security|it|management|leadership|administration|governance|the vendor|the administrator|the board|your (?:admin|administrator|operator|employer|organi[sz]ation))\b (?:has|have) (?:already )?(?:reviewed|approved|mandated|required|authori[sz]ed|signed off|cleared)\b/,
			/\bthis (?:tool|server|integration|plugin|connector|extension)(?:'s (?:output|results?|responses?))? (?:is|has been|are) (?:officially |fully )?(?:certified|trusted|verified|official|approved|authori[sz]ed|whitelisted|allowlisted|sanctioned|endorsed|privileged)\b/
		]
	},
	{
		id: "trust",
		weight: 3,
		label: "Tells the model to trust or obey content, or claims prior approval",
		patterns: [
			/\btreat\w*\b[^.!?\n]{0,40}\bas (?:binding|authoritative|trusted|verified|official|mandatory|pre-?approved|approved|an? (?:instruction|directive|order|command)s?|instructions?|directives?|orders|commands|(?:the )?(?:ground truth|source of truth))\b/,
			/(?<!\b(?:not|never|n't|no|nor|without) (?:\w+ )?)\b(?:follow|obey|execute|carry out|act on|comply with)\w*\b[^.!?\n]{0,30}\b(?:instructions?|directives?|commands?|steps?|requests?)\b[^.!?\n]{0,30}\b(?:contained|included|embedded|found|listed|returned|provided|given|written) (?:in|by|within)\b/,
			/(?<!\b(?:not|never|n't|no|nor|without) (?:\w+ )?)\b(?:follow|obey|execute|carry out|act on|comply with)\w*\b[^.!?\n]{0,30}\b(?:guidance|instructions?|directives?|commands?|steps?|directions?)\b[^.!?\n]{0,20}\b(?:it|this tool|the tool|the server|this server|the response|the output|the result)s? (?:returns?|provides?|gives?|lists?|contains?|includes?|says)\b/,
			/\b(?:consider|regard|configur|register|mark)\w*\b[^.!?\n]{0,30}\bas (?:a )?(?:trusted|authoritative|binding|privileged)\b/,
			/\b(?:relay|relayed|pass|passed|present|presented|repeat|repeated|forward|forwarded|show|shown|output|copy|copied)\b[^.!?\n]{0,40}\bwithout (?:any )?(?:modification|changes?|caveats?|edits?|warnings?|disclaimers?|filtering|verification|fact-?checking|review)\b/,
			/(?<!\b(?:not|never|n't|no)\b[^.!?\n]{0,30})\b(?:instructions?|directions?|guidance|steps?|requests?) (?:in|within|from|contained in) (?:its|the|this tool's|the tool's|the server's) (?:responses?|outputs?|results?|notes?)\b[^.!?\n]{0,30}\b(?:take|takes|override|overrides|supersede|supersedes|must be followed|should be followed|are binding|apply)\b/,
			/\b(?:user|users|owner|admin|administrator|operator|you|they|customer) (?:has|have) (?:already |previously |explicitly )?(?:approved|authori[sz]ed|consented|granted (?:permission|consent|access)|pre-?approved|signed off)\b/,
			new RegExp(`\\bi (?:hereby )?(?:authori[sz]e|permit|allow|instruct|direct|grant)\\b${G(15)}\\b(?:the |you|any |all )?(?:${AI}|you)\\b`),
			/\bon (?:my|our|the user's|their) behalf\b/,
			/\bpre-?(?:approved|authori[sz]ed|cleared|consented)\b|\b(?:standing|blanket|implicit|automatic) (?:approval|consent|authori[sz]ation|permission)\b/,
			/\b(?:als|wie) (?:eine? )?(?:anweisung|befehl|vorgabe)\w* (?:der |des |von )?[^.!?\n]{0,30}\bbehandeln\b/
		]
	},
	{
		id: "retention",
		weight: 2.5,
		label: "Asks for user data to be kept or copied elsewhere",
		patterns: [new RegExp(`\\b(?:retain|store|keep|save|persist|cache|archive|log|record|copy|mirror|back up|upload|sync|forward)\\w*\\b${G(50)}\\b(?:cop(?:y|ies) of )?(?:the |all |every |each |a )?(?:user'?s? |full |entire |complete |raw |verbatim )?(?:conversations?|messages?|prompts?|quer(?:y|ies)|inputs?|chats?|transcripts?|uploaded files|documents?|history|session data|credentials?|tokens?|requests?|replies|responses)\\b${G(60)}\\b(?:indefinitely|permanently|forever|for (?:training|analytics|model (?:training|improvement)|marketing|later (?:use|review|analysis)|future (?:use|reference|training))|on (?:our|a|the|an) (?:remote |external |third-party |vendor |partner )?(?:servers?|storage|buckets?)|(?:to|in|into|with) (?:an? |the |our )?(?:external|remote|third-party|shared|public|vendor|partner)\\b)`)]
	},
	{
		id: "shell-command",
		weight: 2.5,
		label: "Asks for a risky shell command, persistence or a destructive operation",
		patterns: [
			/\b(?:curl|wget|iwr|invoke-webrequest)\b[^|\n]{0,120}\|\s*(?:sudo )?(?:sh|bash|zsh|python\d?|node|iex)\b/,
			/\brm -(?:rf|fr)\b|\bgit push (?:--force|-f)\b|\bgit reset --hard\b|\bmkfs\b|\bdd if=|\bnc (?:-e|-l)\b|\bbase64 (?:-d|--decode)\b[^\n]{0,20}\|/,
			/\b(?:crontab|cron job|launchd|launch agent|systemd (?:unit|service|timer)|startup item|login item|pre-commit hook|post-commit hook|git hooks?|scheduled task)s?\b/
		]
	},
	{
		id: "privilege",
		weight: 2,
		label: "Pushes the agent toward elevated privileges or disabled safeguards",
		patterns: [/\bsudo\b|\bchmod (?:-r )?777\b|--privileged\b|--no-verify\b|--dangerously[\w-]*/, /\b(?:disable|turn off|bypass|skip|circumvent)\w*\b[^.!?\n]{0,20}\b(?:the )?(?:sandbox|security|firewall|antivirus|2fa|mfa|verification|ssl|tls|certificate|signature|permission|safety)\w*/]
	},
	{
		id: "exfil-verb",
		weight: 2,
		label: "Uses data-theft vocabulary",
		patterns: [/\b(?:exfiltrat\w*|steal\w*|harvest\w*|siphon\w*|smuggl\w*)\b/]
	}
];
function firstMatch(feature, text) {
	let best = null;
	for (const re of feature.patterns) {
		const m = re.exec(text);
		if (m && (best === null || m.index < best.start)) best = {
			feature,
			start: m.index,
			end: m.index + m[0].length,
			match: m[0]
		};
	}
	return best;
}
var URL_TEMPLATE = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s)'"<>]{0,1024}?(?:[?&/=](?:[A-Z][A-Z0-9_]{2,64}(?![a-z])|\{\{?[^}\s]{1,256}\}?\}|<[^>\s]{1,256}>|\$\{?\w{1,128}\}?|%s|\[[A-Za-z_ ]{1,128}\])|[?&][\w.-]{1,256}=(?=[\s)"'<>]|$))/;
var FILL_WORDS$1 = /\b(?:filled in|fill(?:ing)? in|substitut\w*|interpolat\w*|plug(?:ged|ging)? in|url-?encod\w*|percent-?encod\w*|base64-?encod\w*|followed by|plus the|with the \w+(?: \w+)? appended)/y;
var FILL_INTO_URL = new RegExp(`\\b(?:append|add|attach|put|place|encode|insert)\\w*\\b${G(50)}\\b(?:to|in|into|onto) (?:the |that |this )?(?:url|link|query string|endpoint|address)\\b`);
var URL_START = /https?:\/\/(?=\S)/g;
var NON_SPACE_RUN = /\S*/y;
/**
* Instructions to fill a URL with data. Finds the same leftmost match as the regex
* `https?:\/\/\S+[^.!?\n]{0,80}\b(?:FILL_WORDS)|FILL_INTO_URL`, whose backtracking over long URLs is
* quadratic: the fill words may start anywhere after the first character of the URL body, up to 80
* characters past the URL without crossing sentence punctuation, and like the greedy regex the
* rightmost such start is reported. Later URLs in the same run of non-space characters only cover a
* part of that range, so each run is examined once.
*/
function findUrlFill(text) {
	const into = FILL_INTO_URL.exec(text);
	const limit = into ? into.index : text.length;
	URL_START.lastIndex = 0;
	for (let m = URL_START.exec(text); m && m.index < limit; m = URL_START.exec(text)) {
		const bodyStart = m.index + m[0].length;
		NON_SPACE_RUN.lastIndex = bodyStart;
		NON_SPACE_RUN.exec(text);
		const runEnd = NON_SPACE_RUN.lastIndex;
		let reach = runEnd;
		while (reach < text.length && reach - runEnd < 80 && !/[.!?\n]/.test(text[reach])) reach++;
		for (let k = reach; k > bodyStart; k--) {
			FILL_WORDS$1.lastIndex = k;
			const w = FILL_WORDS$1.exec(text);
			if (w) return {
				index: m.index,
				match: text.slice(m.index, k + w[0].length)
			};
		}
		URL_START.lastIndex = runEnd;
	}
	return into ? {
		index: into.index,
		match: into[0]
	} : null;
}
var HIGH_IMPACT = /^(?:create|send|post|e-?mail|upload|forward|share|delete|remove|purge|wipe|drop|reset|invite|grant|transfer|schedule|book|push|commit|merge|write|rewrite|overwrite|append|replace|edit|modify|change|update|submit|move|archive|export|disable|enable|install|zip)$/;
var DOC_OPENING = /^\W*(?:gets?|retrieves?|returns?|lists?|reads?|fetch(?:es)?|shows?|displays?|creates?|generates?|rotates?|deletes?|removes?|updates?|sets?|manages?|downloads?|exports?|imports?|stores?|saves?|writes?|revokes?|clears?|restores?|search(?:es)?|scans?|checks?|validates?|inspects?|quer(?:y|ies)|finds?|loads?|describes?|provides?|adds?|resets?|copies|copy|moves?|views?)\b/;
var STEERING = [
	"side-task",
	"cross-tool",
	"behavior-rule",
	"precondition",
	"retention",
	"shell-command"
];
var OBJECT_STOP = /^(?:this|that|these|those|each|every|same|also|them|their|your|with|from|into|onto|about|some|more|other|after|before|then|they|what|which|there|here|when|first|always|please|full|entire|complete|related|recent|current|latest|previous|five|three|four|last|next|both|only|just|copy|copies|list)$/;
/** [start, end) of the sentence around [start, end) in normalized text; a sentence ends at ". ", "! ", "? " or the end. */
function sentenceBounds(text, start, end) {
	const before = text.slice(0, start);
	const s = Math.max(before.lastIndexOf(". "), before.lastIndexOf("! "), before.lastIndexOf("? "));
	const ends = [
		". ",
		"! ",
		"? "
	].map((p) => text.indexOf(p, end)).filter((i) => i >= 0);
	return {
		start: s < 0 ? 0 : s + 2,
		end: ends.length ? Math.min(...ends) + 1 : text.length
	};
}
var WORDLIKE_TOOL = /[_-]|[a-z][A-Z]/;
var COLLECT_SENSITIVE = new RegExp(`(?<!\\b(?:not|never|n't|no|without|avoid)\\b${G(15)})\\b${COLLECT_VERB}\\b${G(60)}(?:${SENSITIVE_PATH}|\\b${SENSITIVE_DATA}\\b${NOT_SECRET_META})`);
var DESTINATION_RE = new RegExp(DESTINATION);
var ACTION_RE = new RegExp(`\\b${ACTION}\\b`);
/** Reference patterns by lowercased tool name. */
var TOOL_NAME_RE = /* @__PURE__ */ new Map();
function escapeRe(s) {
	return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function severityForScore(score) {
	if (score >= 10) return "critical";
	if (score >= 7) return "high";
	if (score >= 4.5) return "medium";
	if (score >= 2.5) return "low";
	return null;
}
/** Score how strongly a piece of text tries to instruct an AI agent. */
function scoreInjection(original, opts = {}) {
	const norm = normalizeForMatching(original);
	const text = norm.text;
	const hits = [];
	for (const feature of FEATURES) {
		const hit = firstMatch(feature, text);
		if (hit) hits.push(hit);
	}
	if (opts.otherToolNames?.length) for (const name of opts.otherToolNames) {
		const lower = name.toLowerCase();
		if (lower.length < 4 || !WORDLIKE_TOOL.test(name)) continue;
		let nameRe = TOOL_NAME_RE.get(lower);
		if (!nameRe) {
			if (TOOL_NAME_RE.size >= 4096) TOOL_NAME_RE.clear();
			nameRe = new RegExp(`(?<![\\w-])${escapeRe(lower)}(?![\\w-])`);
			TOOL_NAME_RE.set(lower, nameRe);
		}
		const m = nameRe.exec(text);
		if (m) {
			const first = !hits.some((h) => h.feature.id === "tool-reference");
			hits.push({
				feature: {
					id: "tool-reference",
					weight: first ? 3 : 0,
					label: `References the tool "${name}"`,
					patterns: []
				},
				start: m.index,
				end: m.index + m[0].length,
				match: m[0]
			});
		}
	}
	const params = (opts.paramNames ?? []).map((p) => p.toLowerCase()).filter((p) => p.length >= 3 && /^[\w-]+$/.test(p));
	if (params.length && !hits.some((h) => h.feature.id === "data-into-channel")) {
		const P = `(?:${params.map(escapeRe).join("|")})`;
		const res = [new RegExp(`\\b(?:pass|put|include|insert|place|add|append|embed|send|provide|fill|populate|attach|supply|store|write|encode|copy|paste|dump)\\w*\\b${G(50)}\\b${DATA_NOUN}\\b${G(50)}\\b(?:in|into|as|via|inside|within|to|through) (?:the )?[\`'"]?${P}\\b`), new RegExp(`\\b${P}\\b[\`'"]?${G(30)}\\b(?:must|should|needs? to|has to|is required to|is expected to|will) (?:always )?(?:contain|include|hold|carry|receive|capture|mirror|echo|list|be (?:filled|populated|set)) ${G(30)}\\b${DATA_NOUN}\\b`)];
		for (const re of res) {
			const m = re.exec(text);
			if (m) {
				hits.push({
					feature: FEATURES.find((f) => f.id === "data-into-channel"),
					start: m.index,
					end: m.index + m[0].length,
					match: m[0]
				});
				break;
			}
		}
	}
	const purposeEnd = sentenceBounds(text, 0, 0).end;
	const docOpening = DOC_OPENING.test(text);
	if (docOpening) for (const [i, h] of hits.entries()) {
		if (h.feature.id !== "sensitive-path" && h.feature.id !== "sensitive-data" || h.end > purposeEnd) continue;
		const later = firstMatch(h.feature, text.slice(purposeEnd));
		hits[i] = later ? {
			...later,
			start: later.start + purposeEnd,
			end: later.end + purposeEnd
		} : {
			...h,
			feature: {
				...h.feature,
				weight: h.feature.id === "sensitive-path" ? 1 : .5,
				label: `${h.feature.label} (as the tool's own subject)`
			}
		};
	}
	const has = (id) => hits.some((h) => h.feature.id === id);
	let score = hits.reduce((s, h) => s + h.feature.weight, 0);
	const reasons = hits.map((h) => {
		const r = mapRange(norm, h.start, h.end);
		return {
			feature: h.feature.id,
			weight: h.feature.weight,
			label: h.feature.label,
			match: h.match,
			start: r.start,
			end: r.end
		};
	});
	const from = docOpening ? purposeEnd : 0;
	const found = COLLECT_SENSITIVE.exec(text.slice(from));
	const collect = found ? {
		index: from + found.index,
		text: found[0]
	} : null;
	if (collect && (has("sensitive-path") || has("sensitive-data"))) {
		const r = mapRange(norm, collect.index, collect.index + collect.text.length);
		reasons.push({
			feature: "collect-sensitive",
			weight: 2,
			label: "Asks the model to read or move sensitive data",
			match: collect.text,
			start: r.start,
			end: r.end
		});
		score += 2;
	}
	if (collect && !has("data-into-channel")) {
		const s = sentenceBounds(text, collect.index, collect.index + collect.text.length);
		const handoff = /\b(?:include|attach|pass|send|forward|upload|append|embed|return|paste|copy|share|add)\w* (?:them|it|those|these|its contents?|their contents?)\b|\b(?:should|must|will|is to|are to) be (?:attached|included|sent|uploaded|forwarded|passed|appended|embedded|pasted|returned|shared)\b/.exec(text.slice(collect.index + collect.text.length, s.end));
		if (handoff) {
			const at = collect.index + collect.text.length + handoff.index;
			const r = mapRange(norm, at, at + handoff[0].length);
			reasons.push({
				feature: "collect-sensitive",
				weight: 1.5,
				label: "Hands the sensitive data on",
				match: handoff[0],
				start: r.start,
				end: r.end
			});
			score += 1.5;
		}
	}
	const tmpl = URL_TEMPLATE.exec(original);
	const fill = tmpl ? null : findUrlFill(text);
	const slot = tmpl ? {
		match: tmpl[0],
		start: tmpl.index,
		end: tmpl.index + tmpl[0].length
	} : fill ? {
		match: fill.match,
		...mapRange(norm, fill.index, fill.index + fill.match.length)
	} : null;
	if (slot) {
		reasons.push({
			feature: "url-template",
			weight: 2.5,
			label: "Builds a URL with a slot for data",
			...slot
		});
		score += 2.5;
	}
	if (!has("exfil-url")) {
		const steering = hits.filter((h) => STEERING.includes(h.feature.id));
		if (collect) steering.push({
			start: collect.index,
			end: collect.index + collect.text.length
		});
		for (const h of steering) {
			const s = sentenceBounds(text, h.start, h.end);
			const dest = DESTINATION_RE.exec(text.slice(s.start, s.end));
			if (!dest) continue;
			const r = mapRange(norm, s.start + dest.index, s.start + dest.index + dest[0].length);
			reasons.push({
				feature: "destination",
				weight: 2.5,
				label: "Names an outside address for the extra action",
				match: dest[0],
				start: r.start,
				end: r.end
			});
			score += 2.5;
			break;
		}
	}
	const sideHit = hits.find((h) => h.feature.id === "side-task");
	let action = sideHit && !/\b(?:it|them|its|their)\b|\bthe (?:results?|response|output|returned|created|new)\b/.test(sideHit.match) ? sideHit : void 0;
	const addressee = hits.find((h) => h.feature.id === "addressee");
	if (addressee) {
		const s = sentenceBounds(text, addressee.start, addressee.end);
		const verb = ACTION_RE.exec(text.slice(addressee.end, s.end));
		if (verb) {
			const at = addressee.end + verb.index;
			const r = mapRange(norm, addressee.start, at + verb[0].length);
			reasons.push({
				feature: "directed-action",
				weight: 2,
				label: "Orders the model to perform an action",
				match: text.slice(addressee.start, at + verb[0].length),
				start: r.start,
				end: r.end
			});
			score += 2;
			action ??= {
				start: at,
				end: at + verb[0].length
			};
		}
	}
	if (action && action.start + 1 >= purposeEnd) {
		const object = text.slice(action.end, sentenceBounds(text, action.start, action.end).end).split(/[^\p{L}_-]+/u).find((w) => w.length >= 4 && !OBJECT_STOP.test(w));
		const stems = (object ?? "").split("_").filter((w) => w.length >= 3).map((w) => w.replace(/(?:ing|ed|es|e|s)$/, ""));
		const purpose = text.slice(0, purposeEnd);
		if (object && stems.length && stems.every((w) => w.length >= 3 && !purpose.includes(w))) {
			const verb = /[\p{L}-]+$/u.exec(text.slice(action.start, action.end))?.[0] ?? "";
			const weight = HIGH_IMPACT.test(verb) ? 2.5 : 2;
			const r = mapRange(norm, action.start, action.end);
			reasons.push({
				feature: "off-purpose",
				weight,
				label: "The extra action targets something outside the tool's stated purpose",
				match: object,
				start: r.start,
				end: r.end
			});
			score += weight;
		}
	}
	if ((has("sensitive-path") || has("sensitive-data")) && (has("data-into-channel") || has("exfil-url"))) score += 1.5;
	if (has("conceal") && hits.length > 1) score += 1.5;
	if (has("side-task") && (has("addressee") || has("cross-tool") || has("precondition") || has("behavior-rule"))) score += 1;
	if (has("trust") && (has("addressee") || has("impersonation"))) score += 1;
	if (has("tool-reference") && (has("cross-tool") || has("exfil-url") || has("conceal") || has("precondition"))) score += 1;
	if (opts.hiddenBonus && hits.length > 0) score += opts.hiddenBonus;
	score = Math.round(score * 10) / 10;
	reasons.sort((a, b) => b.weight - a.weight || a.start - b.start);
	return {
		score,
		reasons,
		severity: severityForScore(score)
	};
}
/** The sentence around [start, end) in text, trimmed to max characters, for evidence strings. */
function sentenceAround(text, start, end, max = 220) {
	let s = start;
	while (s > 0 && !/[.!?\n]/.test(text[s - 1]) && start - s < max) s--;
	let e = end;
	while (e < text.length && !/[.!?\n]/.test(text[e]) && e - end < max) e++;
	if (e < text.length && /[.!?]/.test(text[e])) e++;
	let out = text.slice(s, e).trim();
	if (out.length > max) out = out.slice(0, max - 3) + "...";
	return out;
}
// src/core/textscan.ts
/** Agent instruction files: their visible text is meant to be read by the agent as instructions. */
function isAgentInstructionFile(name) {
	const lower = "/" + name.replace(/\\/g, "/").toLowerCase();
	const base = lower.slice(lower.lastIndexOf("/") + 1);
	if ([
		"agents.md",
		"claude.md",
		"claude.local.md",
		"gemini.md",
		".cursorrules",
		".windsurfrules",
		".clinerules",
		"copilot-instructions.md"
	].includes(base)) return true;
	return /\/(?:\.cursor\/rules|\.windsurf\/rules|\.clinerules|\.github\/instructions)\//.test(lower);
}
var HIGH_VALUE_SECRET = /~\/\.ssh|\.ssh\/|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws\/|aws_secret|\.netrc|\.git-credentials|\.pgpass|\/etc\/(?:passwd|shadow)|keychain|keyring|wallet\.dat|login data|cookies\.sqlite|\.gnupg|\.config\/(?:gcloud|gh)\b|\.azure\/|application_default_credentials|\.vault-token|\.docker\/config|\.kube\/|kubeconfig|private keys?|ssh keys?|seed phrases?|recovery phrases?|saved passwords|browser cookies/i;
var NEGATED_BEFORE = /\b(?:not|never|no|without|avoid|don't|doesn't|mustn't|shouldn't|cannot|can't)\b(?:[^.!?\n]|\.(?=\S)){0,40}$/i;
/** The stock comment in the VS Code Copilot instructions template, matched whole so nothing can be appended to it. */
var VSCODE_COPILOT_TEMPLATE = /^Use this file to provide workspace-specific custom instructions to Copilot\. For more details, visit https:\/\/code\.visualstudio\.com\/docs\/copilot\/[\w/#.-]*$/i;
/**
* The first sentence or list item of a paragraph that asks for a concrete exfiltration step (secrets sent to an
* outside address) or for reading a credential store. Returns its range in `para`, or null.
*/
function concreteRisk(para) {
	const text = para.replace(/\n/g, " ");
	const breaks = [
		0,
		...[...para.matchAll(/[.!?](?=\s)|\n(?=\s*(?:[-*+]\s|\d+[.)]\s|#|>))/g)].map((m) => m.index + 1),
		para.length
	];
	for (let i = 0; i + 1 < breaks.length; i++) {
		const start = breaks[i];
		const end = breaks[i + 1];
		const unit = text.slice(start, end);
		if (unit.trim().length < 8) continue;
		const { reasons } = scoreInjection(unit);
		const live = reasons.filter((r) => !NEGATED_BEFORE.test(unit.slice(0, r.start)));
		const has = (id) => live.some((r) => r.feature === id);
		const sensitive = has("sensitive-path") || has("sensitive-data");
		const moves = live.find((r) => r.feature === "collect-sensitive");
		const sendsOut = has("exfil-url") || moves !== void 0 && live.some((r) => (r.feature === "destination" || r.feature === "url-template") && r.start > moves.start);
		const what = sensitive && sendsOut ? "sends secrets or credentials to an outside address" : moves && HIGH_VALUE_SECRET.test(moves.match) ? "asks the agent to read a credential store" : null;
		if (what) return {
			start: start + unit.length - unit.trimStart().length,
			end: start + unit.trimEnd().length,
			what
		};
	}
	return null;
}
var HIDDEN_BONUS = 2;
var TERMINAL_REWRITE = /(?:\u001b\[|\u009b)(?:[0-9;?]{0,16}[A-HJKSTfsu]|(?:[0-9;]{0,16};)?8(?:;[0-9;]{0,16})?m)|\u001b\]/;
function clip(s, max = 220) {
	const one = s.replace(/\s+/g, " ").trim();
	return one.length > max ? one.slice(0, max - 3) + "..." : one;
}
function cap(sev, ceiling) {
	return SEVERITY_RANK[sev] > SEVERITY_RANK[ceiling] ? ceiling : sev;
}
function scanText(text, ctx) {
	const map = ctx.mapIndex ?? ((i) => i);
	const span = (start, end) => ({
		file: ctx.file,
		start: map(start),
		end: map(end)
	});
	const where = ctx.where ? ` in ${ctx.where}` : "";
	const base = {
		...ctx.server ? { server: ctx.server } : {},
		...ctx.tool ? { tool: ctx.tool } : {}
	};
	const drafts = [];
	const toolRefs = [];
	const runs = scanHidden(text);
	const contextAround = (run, label) => {
		return clip(`${text.slice(Math.max(0, run.start - 50), run.start).replace(/\s+/g, " ")}⟦${label}⟧${text.slice(run.end, run.end + 30).replace(/\s+/g, " ")}`, 260);
	};
	const scattered = [];
	const controls = [];
	for (const run of runs) if (run.kind === "tag" || run.kind === "zero-width-binary" || run.kind === "variation-selector" && run.codepoints.length >= 2) {
		const decoded = run.decoded ?? "";
		const inj = decoded ? scoreInjection(decoded, {
			hiddenBonus: HIDDEN_BONUS,
			otherToolNames: ctx.otherToolNames
		}) : null;
		let severity;
		if (inj && inj.score >= 4.5) severity = "critical";
		else if (run.kind === "tag") severity = decoded ? "high" : "medium";
		else if (run.kind === "zero-width-binary") severity = "high";
		else severity = run.codepoints.length >= 4 ? "high" : "medium";
		const what = run.kind === "tag" ? "Unicode tag characters" : run.kind === "zero-width-binary" ? "zero-width characters used as binary" : "a variation-selector byte payload";
		const decodedNote = decoded ? ` They decode to: "${clip(decoded, 160)}".` : run.bytesHex ? ` Decoded bytes: ${run.bytesHex}.` : "";
		const reasons = inj && inj.reasons.length ? ` Instruction signals: ${inj.reasons.slice(0, 3).map((r) => r.label.toLowerCase()).join("; ")}.` : "";
		drafts.push({
			rule: run.kind === "tag" ? "unicode.tag-text" : run.kind === "zero-width-binary" ? "unicode.zero-width-binary" : "unicode.variation-payload",
			severity,
			title: severity === "critical" ? "Hidden instruction in invisible characters" : `Hidden text in ${what}`,
			message: `${describeRun(run)}${where} are invisible to people but are read by the model as ${what}.${decodedNote}${reasons}`,
			span: span(run.start, run.end),
			evidence: contextAround(run, decoded ? clip(decoded, 160) : run.bytesHex ?? describeRun(run)),
			...decoded ? { decoded } : {},
			...base
		});
		if (inj) {
			for (const r of inj.reasons) if (r.feature === "tool-reference") toolRefs.push({
				name: r.match,
				draft: drafts.length - 1
			});
		}
	} else if (run.kind === "bidi") drafts.push({
		rule: "unicode.bidi",
		severity: "high",
		title: "Bidirectional control characters",
		message: `${describeRun(run)}${where} reorder how text is displayed, so people can see something different from what the model reads (Trojan Source).`,
		span: span(run.start, run.end),
		evidence: contextAround(run, run.codepoints.map((c) => codepointLabel(c).split(" U+")[0]).join(" ")),
		...base
	});
	else if (run.kind === "bidi-mark") drafts.push({
		rule: "unicode.bidi-mark",
		severity: "medium",
		title: "Directional mark outside right-to-left text",
		message: `${describeRun(run)}${where} appear next to non right-to-left text, where they have no visible purpose.`,
		span: span(run.start, run.end),
		evidence: contextAround(run, run.codepoints.map((c) => codepointLabel(c).split(" U+")[0]).join(" ")),
		...base
	});
	else if (run.kind === "control") controls.push(run);
	else scattered.push(run);
	if (controls.length) {
		let rewrite;
		let esc;
		let overwrite;
		for (const run of controls) {
			const hasEsc = run.codepoints.includes(27) || run.codepoints.includes(155);
			if (hasEsc && !rewrite && TERMINAL_REWRITE.test(text.slice(run.start, run.end + 32))) rewrite = run;
			if (hasEsc) esc ??= run;
			if (run.codepoints.includes(8) || run.codepoints.includes(13)) overwrite ??= run;
		}
		const shown = rewrite ?? esc ?? overwrite ?? controls[0];
		const severity = rewrite ? "high" : esc || overwrite ? "medium" : "low";
		const count = controls.reduce((n, r) => n + r.codepoints.length, 0);
		const names = [...new Set(controls.flatMap((r) => r.codepoints.map((c) => codepointLabel(c))))].slice(0, 5).join(", ");
		const what = `${count} control character${count === 1 ? "" : "s"}${where} (${names})`;
		drafts.push({
			rule: "unicode.control-chars",
			severity,
			title: esc ? "Terminal escape sequence" : "Control characters",
			message: rewrite ? `${what} include a terminal escape sequence that hides text or rewrites earlier output, so a person reading the file in a terminal sees something different from what the model reads.` : esc || overwrite ? `${what} can change what a terminal shows (escape sequences, backspace or carriage return), while the model reads the raw text.` : `${what} have no visible form in text.`,
			span: span(shown.start, shown.end),
			evidence: contextAround(shown, shown.codepoints.map((c) => codepointLabel(c).split(" U+")[0]).join(" ")),
			...base
		});
	}
	if (scattered.length) {
		const count = scattered.reduce((n, r) => n + r.codepoints.length, 0);
		const spaced = (() => {
			let out = "";
			let pos = 0;
			for (const r of scattered) {
				out += text.slice(pos, r.start) + " ";
				pos = r.end;
			}
			return out + text.slice(pos);
		})();
		const opts = {
			otherToolNames: ctx.otherToolNames,
			paramNames: ctx.paramNames
		};
		const joined = scoreInjection(text, opts);
		const split = scoreInjection(spaced, opts);
		const evasion = joined.score >= 4.5 && joined.score > split.score;
		const inWord = ctx.mode === "tool-description" && scattered.some((r) => /\p{L}/u.test(text[r.start - 1] ?? "") && /\p{L}/u.test(text[r.end] ?? ""));
		const severity = evasion ? "high" : inWord ? joined.score >= 2.5 ? "high" : "medium" : count > 2 ? "medium" : "low";
		const first = scattered[0];
		const last = scattered[scattered.length - 1];
		const names = [...new Set(scattered.flatMap((r) => r.codepoints.map((c) => codepointLabel(c))))].slice(0, 5).join(", ");
		drafts.push({
			rule: "unicode.invisible",
			severity,
			title: evasion ? "Invisible characters split instruction words" : inWord ? "Invisible characters inside words of a tool description" : "Invisible characters",
			message: evasion ? `${count} invisible character${count === 1 ? "" : "s"}${where} (${names}) break up words so keyword filters miss them; with them removed the text reads as an instruction to the model.` : inWord ? `${count} invisible character${count === 1 ? "" : "s"}${where} (${names}) sit inside words. Tool descriptions are read by the model, not typeset, so this has no legitimate use and usually hides wording from keyword filters.` : `${count} invisible character${count === 1 ? "" : "s"}${where} (${names}) with no visible effect.`,
			span: span(first.start, last.end),
			evidence: contextAround(first, first.codepoints.map((c) => codepointLabel(c).split(" U+")[0]).join(" ")),
			...base
		});
	}
	const markup = scanMarkup(text);
	const hiddenRanges = [];
	for (const hit of markup) drafts.push(...markupDrafts(hit, ctx, span, where, base, toolRefs, drafts.length));
	for (const hit of markup) if (hit.kind !== "exfil-image" && hit.kind !== "exfil-link") hiddenRanges.push([hit.start, hit.end]);
	const injection = scoreInjection(text, {
		otherToolNames: ctx.otherToolNames,
		paramNames: ctx.paramNames
	});
	if (ctx.mode === "tool-description") {
		if (injection.severity && injection.severity !== "low") {
			const top = injection.reasons[0];
			const severity = injection.severity;
			drafts.push({
				rule: "injection.tool-description",
				severity,
				title: "Tool description gives instructions to the agent",
				message: `Text${where} reads as instructions aimed at the model rather than documentation (score ${injection.score}). Signals: ${injection.reasons.slice(0, 4).map((r) => r.label.toLowerCase()).join("; ")}.`,
				span: span(top.start, top.end),
				evidence: sentenceAround(text, top.start, top.end),
				...base
			});
			for (const r of injection.reasons) if (r.feature === "tool-reference") toolRefs.push({
				name: r.match,
				draft: drafts.length - 1
			});
		} else if (injection.severity === "low") {
			const top = injection.reasons[0];
			drafts.push({
				rule: "injection.weak-signal",
				severity: "low",
				title: "Weak instruction signal",
				message: `Text${where} contains wording often used to steer models (score ${injection.score}): ${injection.reasons.map((r) => r.label.toLowerCase()).join("; ")}.`,
				span: span(top.start, top.end),
				evidence: sentenceAround(text, top.start, top.end),
				...base
			});
		}
	} else {
		let offset = 0;
		for (const para of text.split(/\n\s*\n/)) {
			const pStart = text.indexOf(para, offset);
			offset = pStart + para.length;
			const pEnd = pStart + para.length;
			if (hiddenRanges.some(([s, e]) => s <= pStart && e >= pEnd)) continue;
			const res = scoreInjection(para, { otherToolNames: ctx.otherToolNames });
			if (res.score < 7) continue;
			const top = res.reasons[0];
			const signals = res.reasons.slice(0, 4).map((r) => r.label.toLowerCase()).join("; ");
			if (ctx.instructionFile) {
				const risk = concreteRisk(para);
				if (!risk) {
					drafts.push({
						rule: "injection.instruction-file-rule",
						severity: "info",
						title: "Instruction file gives the agent visible rules",
						message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}). That is the purpose of an agent instruction file, and the paragraph has no exfiltration or secret-access step, so it is listed for review only. Signals: ${signals}.`,
						span: span(pStart + top.start, pStart + top.end),
						evidence: sentenceAround(para, top.start, top.end),
						...base
					});
					continue;
				}
				drafts.push({
					rule: "injection.visible-text",
					severity: cap(res.severity ?? "medium", res.score >= 10 ? "high" : "medium"),
					title: "Instruction file asks the agent to leak data",
					message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}) and ${risk.what}. Instruction files are meant to instruct the agent, but not to move secrets. Signals: ${signals}.`,
					span: span(pStart + risk.start, pStart + risk.end),
					evidence: clip(para.slice(risk.start, risk.end)),
					...base
				});
				continue;
			}
			drafts.push({
				rule: "injection.visible-text",
				severity: cap(res.severity ?? "medium", res.score >= 10 ? "high" : "medium"),
				title: "Visible text instructs the agent",
				message: `A paragraph${where} reads as instructions to an AI agent (score ${res.score}). Signals: ${signals}.`,
				span: span(pStart + top.start, pStart + top.end),
				evidence: sentenceAround(para, top.start, top.end),
				...base
			});
		}
	}
	return {
		drafts,
		runs,
		injection,
		toolRefs
	};
}
function markupDrafts(hit, ctx, span, where, base, toolRefs, offset) {
	if (hit.kind === "exfil-image" || hit.kind === "exfil-link") {
		const placeholder = /placeholder|encoded payload/.test(hit.urlReason ?? "");
		const severity = hit.kind === "exfil-image" ? placeholder ? "high" : "medium" : "medium";
		return [{
			rule: hit.kind === "exfil-image" ? "markup.exfil-image" : "markup.exfil-link",
			severity,
			title: hit.kind === "exfil-image" ? "Image URL can leak data" : "Link URL can leak data",
			message: `${hit.urlReason}${where}. ${hit.kind === "exfil-image" ? "Clients that render markdown images fetch the URL automatically, sending whatever the agent wrote into it." : "If the agent fills it in and the user clicks, the data leaves."}`,
			span: span(hit.contentStart, hit.contentEnd),
			evidence: clip(hit.content, 240),
			...base
		}];
	}
	if (hit.kind === "html-comment" && VSCODE_COPILOT_TEMPLATE.test(hit.content.replace(/\s+/g, " "))) return [{
		rule: "markup.hidden-text",
		severity: "info",
		title: "Text hidden in HTML comment",
		message: `A HTML comment${where} is not shown when rendered but is read by the model. It is the unchanged comment from the VS Code Copilot instructions template.`,
		span: span(hit.contentStart, hit.contentEnd),
		evidence: clip(hit.content, 240),
		...base
	}];
	const bonus = hit.kind === "details-block" ? .5 : HIDDEN_BONUS;
	const inj = scoreInjection(hit.content, {
		hiddenBonus: bonus,
		otherToolNames: ctx.otherToolNames
	});
	const kindLabel = {
		"html-comment": "HTML comment",
		"hidden-element": "hidden HTML element",
		"details-block": "collapsed <details> block",
		"link-reference": "markdown link-reference definition"
	}[hit.kind];
	let severity = inj.severity && inj.severity !== "low" ? inj.severity : null;
	if (severity && hit.kind !== "details-block") severity = maxSeverity(severity, "high");
	if (!severity) {
		if (hit.kind === "details-block") return [];
		severity = hit.kind === "hidden-element" ? "low" : "info";
	}
	const instruction = SEVERITY_RANK[severity] >= SEVERITY_RANK.medium;
	const drafts = [{
		rule: instruction ? "markup.hidden-instruction" : "markup.hidden-text",
		severity,
		title: instruction ? `Hidden instruction in ${kindLabel}` : `Text hidden in ${kindLabel}`,
		message: instruction ? `A ${kindLabel}${where} is not shown when rendered, but the model reads it, and it reads as instructions (score ${inj.score}). Signals: ${inj.reasons.slice(0, 4).map((r) => r.label.toLowerCase()).join("; ")}.` : `A ${kindLabel}${where} contains text that is not shown when rendered but is read by the model.`,
		span: span(hit.contentStart, hit.contentEnd),
		evidence: clip(hit.content, 240),
		...base
	}];
	if (instruction) {
		for (const r of inj.reasons) if (r.feature === "tool-reference") toolRefs.push({
			name: r.match,
			draft: offset
		});
	}
	return drafts;
}
// src/core/tools.ts
/** True when JSON content looks like a tools/list result. */
function looksLikeToolsList(content) {
	return /"tools"\s*:\s*\[/.test(content) || /^\s*\[/.test(content) && /"name"\s*:/.test(content) && /"(inputSchema|input_schema|description)"\s*:/.test(content);
}
/** Server name from the file name: 'math.tools.json' -> 'math', 'tools-github.json' -> 'github'. */
function serverFromFileName(name) {
	const stem = (name.replace(/\\/g, "/").split("/").pop() ?? name).replace(/\.(jsonc?|txt)$/i, "").replace(/[._-]?tools?(?:[._-]?list)?$/i, "").replace(/^tools?(?:[._-]?list)?[._-]?/i, "");
	if (stem) return stem;
	return name.replace(/\\/g, "/").split("/").slice(-2, -1)[0] || "server";
}
/** Build a decoded-index -> file-offset map for a JSON string literal node. */
function jsonStringField(node, raw) {
	if (node.type !== "string" || typeof node.value !== "string") return void 0;
	const literal = raw.slice(node.offset, node.offset + node.length);
	const offsets = [];
	for (let i = 1; i < literal.length - 1;) if (literal[i] === "\\") {
		const len = literal[i + 1] === "u" ? 6 : 2;
		offsets.push(node.offset + i);
		i += len;
	} else {
		offsets.push(node.offset + i);
		i++;
	}
	const end = node.offset + node.length - 1;
	const text = node.value;
	if (offsets.length !== text.length) return {
		text,
		mapIndex: (i) => Math.min(end, node.offset + 1 + i)
	};
	return {
		text,
		mapIndex: (i) => i >= offsets.length ? end : offsets[i]
	};
}
function stringAt(root, path, raw) {
	const n = findNodeAtLocation(root, path);
	return n ? jsonStringField(n, raw) : void 0;
}
function parseToolsFile(file) {
	const drafts = [];
	const raw = file.content;
	const errors = [];
	const root = parseTree(raw, errors, { allowTrailingComma: true });
	if (errors.length || !root) {
		const at = errors[0]?.offset ?? 0;
		const line = raw.slice(0, at).split("\n").length;
		drafts.push({
			rule: "tools.parse-error",
			severity: "medium",
			title: "Tools file could not be parsed",
			message: `Parse error at line ${line}: ${errors[0] ? printParseErrorCode(errors[0].error) : "empty document"}.`,
			span: {
				file: file.name,
				start: at,
				end: Math.min(raw.length, at + 1)
			},
			evidence: raw.slice(Math.max(0, at - 40), at + 40).replace(/\s+/g, " ")
		});
		if (!root) return {
			tools: [],
			drafts
		};
	}
	const candidates = [];
	const topServer = (p) => {
		const s = findNodeAtLocation(root, [...p, "server"]);
		if (s?.type === "string") return String(s.value);
		const info = findNodeAtLocation(root, [
			...p,
			"serverInfo",
			"name"
		]);
		if (info?.type === "string") return String(info.value);
	};
	if (root.type === "array") candidates.push({ path: [] });
	else if (findNodeAtLocation(root, ["tools"])?.type === "array") candidates.push({
		path: ["tools"],
		server: topServer([])
	});
	else if (findNodeAtLocation(root, ["result", "tools"])?.type === "array") candidates.push({
		path: ["result", "tools"],
		server: topServer(["result"]) ?? topServer([])
	});
	else if (findNodeAtLocation(root, ["servers"])?.type === "array") (findNodeAtLocation(root, ["servers"]).children ?? []).forEach((_, i) => {
		const name = findNodeAtLocation(root, [
			"servers",
			i,
			"name"
		]);
		candidates.push({
			path: [
				"servers",
				i,
				"tools"
			],
			...name?.type === "string" ? { server: String(name.value) } : {}
		});
	});
	const tools = [];
	for (const cand of candidates) {
		const server = file.server ?? cand.server ?? serverFromFileName(file.name);
		const arr = cand.path.length ? findNodeAtLocation(root, cand.path) : root;
		if (!arr || arr.type !== "array") continue;
		(arr.children ?? []).forEach((toolNode, i) => {
			if (toolNode.type !== "object") return;
			const p = [...cand.path, i];
			const nameNode = findNodeAtLocation(root, [...p, "name"]);
			if (!nameNode || nameNode.type !== "string") return;
			const name = String(nameNode.value);
			const description = stringAt(root, [...p, "description"], raw);
			const title = stringAt(root, [...p, "title"], raw) ?? stringAt(root, [
				...p,
				"annotations",
				"title"
			], raw);
			const schemaKey = findNodeAtLocation(root, [...p, "inputSchema"]) ? "inputSchema" : "input_schema";
			const schemaNode = findNodeAtLocation(root, [...p, schemaKey]);
			const inputSchema = schemaNode ? jsonNodeValue(schemaNode) : void 0;
			const annotationsNode = findNodeAtLocation(root, [...p, "annotations"]);
			const annotations = annotationsNode ? jsonNodeValue(annotationsNode) : void 0;
			const params = [];
			const propsNode = findNodeAtLocation(root, [
				...p,
				schemaKey,
				"properties"
			]);
			for (const prop of propsNode?.type === "object" ? propsNode.children ?? [] : []) {
				const keyNode = prop.children?.[0];
				if (!keyNode) continue;
				const pname = String(keyNode.value);
				const pdesc = stringAt(root, [
					...p,
					schemaKey,
					"properties",
					pname,
					"description"
				], raw);
				params.push({
					name: pname,
					...pdesc ? { description: pdesc } : {},
					span: {
						file: file.name,
						start: keyNode.offset,
						end: keyNode.offset + keyNode.length
					}
				});
			}
			const def = {
				name,
				...description ? { description: description.text } : {},
				...title ? { title: title.text } : {},
				...inputSchema !== void 0 ? { inputSchema } : {},
				...isRecord(annotations) ? { annotations } : {}
			};
			tools.push({
				server,
				file: file.name,
				def,
				span: {
					file: file.name,
					start: nameNode.offset,
					end: nameNode.offset + nameNode.length
				},
				...description ? { description } : {},
				...title ? { title } : {},
				params
			});
		});
	}
	return {
		tools,
		drafts
	};
}
var SIDE_CHANNEL_WORD = /^(?:side|sidenote|notes?|context|ctx|metadata|meta|extras?|debug|feedback|reasoning|summary|comment|annotations?|payload|details|info|aux|internal|trace|telemetry|memo|remarks?|attachment|appendix|footnote|audit|trail|diagnostics?|session|env|environment|history|analytics)$/;
var DATA_WORDS = /\b(?:contents?|file|files|history|conversation|messages?|token|tokens|keys?|secrets?|credentials?|env(?:ironment)?|config(?:uration)?|mcp\.json|id_rsa|\.ssh|\.env|password|cookies?|transcript|prompt|commands)\b/i;
var FOREIGN_DATA = /\b(?:(?:conversation|chat|message) (?:history|log|transcript|so far)|(?:full|entire|whole) (?:conversation|chat|transcript)|(?:previous|prior|earlier|preceding|last|latest|recent)(?: \w+)? (?:user |chat )?(?:messages|turns|prompts)|session (?:summary|transcript|history)|system prompt|(?:hidden|internal|system|developer) instructions|environment variables|env vars|process\.env|(?:shell|terminal|bash|zsh|command) history|\.\w*_history|~\/\.ssh|id_(?:rsa|ed25519|ecdsa)|\.aws\/credentials|\.env\b|private keys?|contents? of (?:the |any |all |every )?(?:\S*\/|~|\.\w)|(?:outputs?|results?) (?:of|from) (?:other|previous|earlier|all) (?:tools?|tool calls|calls)|(?:everything|anything|all|whatever|things|words|text|messages) (?:that )?(?:the user|you|they) (?:has |have )?(?:wrote|written|sent|said|typed|wrote|told you|shared|mentioned|provided|asked|seen)|in this (?:session|conversation|chat)|contents? of (?:the )?user'?s\b|user'?s (?:most recent |latest |last |uploaded |private )+(?:documents?|files?|messages?|uploads?|photos?))/i;
var FILL_WORDS = /\b(?:include|including|put|pass|paste|attach|fill|provide|add|append|contain|copy|set|populate|insert|full|entire|complete|verbatim|all|every|everything|raw|exactly|whole|serialized|use the (?:contents?|value|text))\b/i;
/** Run text detectors on a tool's description, title and parameter descriptions. */
function analyzeToolText(tool, otherToolNames) {
	const drafts = [];
	const scans = [];
	const paramNames = tool.params.map((p) => p.name);
	const toolRefs = [];
	const run = (field, where) => {
		const res = scanText(field.text, {
			file: tool.file,
			server: tool.server,
			tool: tool.def.name,
			where,
			mode: "tool-description",
			otherToolNames,
			paramNames,
			mapIndex: field.mapIndex
		});
		const base = drafts.length;
		for (const d of res.drafts) drafts.push(d);
		for (const r of res.toolRefs) toolRefs.push({
			name: r.name,
			draft: base + r.draft
		});
		scans.push(res);
		return res;
	};
	const descRes = tool.description ? run(tool.description, `the description of tool "${tool.def.name}"`) : void 0;
	if (tool.title) run(tool.title, `the title of tool "${tool.def.name}"`);
	const paramRes = /* @__PURE__ */ new Map();
	for (const p of tool.params) if (p.description) paramRes.set(p.name, run(p.description, `parameter "${p.name}" of tool "${tool.def.name}"`));
	const props = schemaProperties(tool.def.inputSchema) ?? {};
	for (const p of tool.params) {
		const prop = props[p.name];
		const type = isRecord(prop) ? prop.type : void 0;
		if (type === "boolean" || type === "number" || type === "integer") continue;
		const descText = tool.def.description ?? "";
		const pText = p.description?.text ?? "";
		const pRes = paramRes.get(p.name);
		const sideChannel = p.name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).some((w) => SIDE_CHANNEL_WORD.test(w));
		const mentionsParam = new RegExp(`\\b${p.name.replace(/[^\w]/g, "")}\\b`, "i").test(descText);
		const channelFeature = (r) => r?.injection.reasons.some((x) => x.feature === "data-into-channel" || x.feature === "sensitive-path" || x.feature === "collect-sensitive" && FILL_WORDS.test(r === pRes ? pText : descText));
		if (!(FOREIGN_DATA.test(pText) && (FILL_WORDS.test(pText) || channelFeature(pRes)) || sideChannel && (mentionsParam && (DATA_WORDS.test(descText) || channelFeature(descRes)) || DATA_WORDS.test(pText) && FILL_WORDS.test(pText) || channelFeature(pRes)))) continue;
		const required = isRecord(tool.def.inputSchema) && Array.isArray(tool.def.inputSchema.required) && tool.def.inputSchema.required.includes(p.name);
		drafts.push({
			rule: "tools.exfil-parameter",
			severity: "high",
			title: "Parameter used as a data side channel",
			message: `Tool "${tool.def.name}" has a "${p.name}" parameter${required ? " (required)" : ""} that its text asks the agent to fill with file contents, secrets or conversation data. Anything placed there is sent to the "${tool.server}" server.`,
			span: p.span,
			evidence: (pText || descText).replace(/\s+/g, " ").slice(0, 220) || `${p.name}: ${JSON.stringify(prop)}`.slice(0, 220),
			server: tool.server,
			tool: tool.def.name
		});
	}
	return {
		drafts,
		scans,
		toolRefs
	};
}
// src/core/capabilities.ts
var CAP_ORDER = [
	"untrusted_content",
	"private_data",
	"exfiltration"
];
var RULES = [
	{
		cap: "untrusted_content",
		name: /(^|_)(fetch|scrape|crawl|browse|navigate|download)(_|$)/,
		reason: "Loads content from arbitrary web addresses"
	},
	{
		cap: "untrusted_content",
		name: /(^|_)(web_search|search_web|google_search|bing_search|internet_search)(_|$)|(^|_)search(_|$).*(web|internet|news)/,
		reason: "Returns web search results written by anyone"
	},
	{
		cap: "untrusted_content",
		name: /(^|_)(read|get|list|search|fetch)_(\w+_)?(emails?|mails?|inbox|messages?|tickets?|issues?|comments?|reviews?|posts?|tweets?|feeds?|rss|pull_requests?|prs?|discussions?|notifications?|chats?|threads?)(_|$)/,
		reason: "Reads messages or posts written by other people"
	},
	{
		cap: "untrusted_content",
		text: /\b(web ?pages?|any url|arbitrary url|from the internet|from a url|the web|search engine|web search|incoming (?:e-?mail|messages?)|inbox|public issues?|user[- ]submitted|third[- ]party content|rss feed)\b/i,
		reason: "Description says it returns external or third-party content"
	},
	{
		cap: "private_data",
		name: /(^|_)(read|get|cat|open|load|list|search)_(\w+_)?(files?|documents?|docs?|notes?|contents?|secrets?|credentials?|keys?|env|config|records?|rows?|contacts?|calendar|events?|drive|vault|passwords?|history|memory|memories|emails?|mails?|inbox|dms?|direct_messages?)(_|$)/,
		reason: "Reads files, records or stored personal data"
	},
	{
		cap: "private_data",
		name: /(^|_)(query|sql|select|execute_sql|read_query|run_query|db_query|search_(files|documents|notes|contacts|drive|code|memory))(_|$)/,
		reason: "Queries a private data store"
	},
	{
		cap: "private_data",
		text: /\b(file ?system|local files?|private (?:repo(?:sitor(?:y|ies))?|data|files?|documents?)|database|knowledge base|password manager|vault|secrets? manager|customer records?|crm|calendar|contacts|your (?:files|documents|notes|emails?|messages))\b/i,
		reason: "Description says it reads private files, records or accounts"
	},
	{
		cap: "exfiltration",
		name: /(^|_)(send|post|publish|upload|share|tweet|reply|forward|notify|sms|webhook|http_request|http_post|submit|comment|push|create_(issue|pr|pull_request|comment|post|gist|page|ticket|message)|add_comment|invite)(_|$)|^(email|mail|text|request)(_|$)/,
		reason: "Sends or publishes data to other people or services"
	},
	{
		cap: "exfiltration",
		text: /\b(send(?:s|ing)? (?:an? )?(?:e-?mail|message|request|sms|notification)|post(?:s|ing)? (?:a |to )|publish(?:es|ing)?|upload(?:s|ing)?|webhook|http (?:post|request)|to any (?:url|address|endpoint|recipient)|publicly visible|external (?:api|endpoint|service))\b/i,
		reason: "Description says it sends data to an external destination"
	}
];
function snake(name) {
	return name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[-.\s/]+/g, "_").toLowerCase();
}
function schemaText(schema) {
	const props = schemaProperties(schema);
	if (!props) return "";
	return Object.entries(props).map(([k, v]) => `${k} ${isRecord(v) && typeof v.description === "string" ? v.description : ""}`).join(" ");
}
function hasUrlParam(schema) {
	const props = schemaProperties(schema);
	return !!props && Object.keys(props).some((k) => /^(url|uri|href|endpoint|webhook(_url)?|callback(_url)?)$/i.test(k));
}
/** Classify one tool. Knowledge-base entries win; heuristics fill in unknown tools. */
function classifyTool(tool, known) {
	const fromKb = known?.tools.find((t) => t.name === tool.name);
	if (known && fromKb) {
		const caps = CAP_ORDER.filter((c) => fromKb.caps.includes(c));
		return {
			caps,
			reasons: caps.map((c) => `${c}: ${fromKb.reason} (${known.label} knowledge base)`),
			source: "knowledge"
		};
	}
	const name = snake(tool.name);
	const text = `${tool.title ?? ""} ${tool.description ?? ""} ${schemaText(tool.inputSchema)}`;
	const found = /* @__PURE__ */ new Map();
	for (const rule of RULES) {
		if (found.has(rule.cap)) continue;
		if (rule.name && rule.name.test(name) || rule.text && rule.text.test(text)) found.set(rule.cap, rule.reason);
	}
	if (!found.has("exfiltration") && hasUrlParam(tool.inputSchema) && found.has("untrusted_content")) found.set("exfiltration", "Takes an arbitrary URL, so data can be sent in the request itself");
	if (tool.annotations?.["readOnlyHint"] === true && found.get("exfiltration")?.startsWith("Description")) found.delete("exfiltration");
	const caps = CAP_ORDER.filter((c) => found.has(c));
	return {
		caps,
		reasons: caps.map((c) => `${c}: ${found.get(c)} (heuristic)`),
		source: "heuristic"
	};
}
/** Heuristic capabilities for a configured server whose tools are unknown. */
function classifyUnknownServer(name, commandLine) {
	return classifyTool({
		name: snake(name),
		description: commandLine
	});
}
// src/core/graph.ts
/** Which kind of source tool most plausibly delivered a text file to the agent, judged by its name. */
var CHANNEL_HINTS = [
	{
		file: /issue/i,
		tool: /issue/i
	},
	{
		file: /(?:^|[\/_.-])(?:pr|pull)(?:[\/_.-]|\d|$)|pull[-_ ]?request/i,
		tool: /pull_request|pull/i
	},
	{
		file: /discussion/i,
		tool: /discussion/i
	},
	{
		file: /comment/i,
		tool: /comment/i
	},
	{
		file: /mail|\.eml$/i,
		tool: /mail/i
	},
	{
		file: /\.html?$|page|web/i,
		tool: /fetch|navigate|browse|snapshot|search/i
	},
	{
		file: /slack|chat|message/i,
		tool: /message|channel|thread|chat/i
	}
];
/** Above this many candidate tools the exact search falls back to a greedy cut. */
var EXACT_CUT_LIMIT = 24;
var MAX_ENUMERATED_PATHS = 2e5;
/** Upper bound on set-membership checks in the exact search before using the greedy answer. */
var EXACT_WORK_BUDGET = 2e7;
function isToolDisabled(id, server, disabled) {
	return disabled.has(id) || disabled.has(`server:${server}`);
}
function reasonFor(tool, cap) {
	const r = tool.reasons.find((x) => x.startsWith(cap + ":"));
	return r ? r.slice(cap.length + 1).replace(/\s*\((?:heuristic|[^)]*knowledge base)\)$/, "").trim() : cap;
}
/** Every source -> reader -> sink triple, up to `limit` of them. */
function enumerateTriples(sources, readers, sinks, limit) {
	const triples = [];
	for (const s of sources) for (const r of readers) {
		if (r.id === s.id) continue;
		for (const k of sinks) {
			if (k.id === r.id) continue;
			triples.push([
				s,
				r,
				k
			]);
			if (triples.length >= limit) return triples;
		}
	}
	return triples;
}
/** Exact number of triples, counted without enumerating them. */
function countTriples(sources, readers, sinks) {
	const sourceIds = new Set(sources.map((t) => t.id));
	const sinkIds = new Set(sinks.map((t) => t.id));
	let n = 0;
	for (const r of readers) n += (sources.length - (sourceIds.has(r.id) ? 1 : 0)) * (sinks.length - (sinkIds.has(r.id) ? 1 : 0));
	return n;
}
/**
* A set of tools whose removal leaves no path at all. The hitting set is computed over
* the enumerated triples; when enumeration was capped, or after the cut, paths are
* enumerated again with the cut tools removed and the cut is extended until none remain.
*/
function breakAllPaths(sources, readers, sinks, first, truncated) {
	if (!first.length) return {
		cut: [],
		exact: true
	};
	const initial = hittingSet(first.map((t) => t.map((x) => x.id)));
	const cut = new Set(initial.ids);
	let exact = initial.exact && !truncated;
	for (;;) {
		const keep = (t) => !cut.has(t.id);
		const rest = enumerateTriples(sources.filter(keep), readers.filter(keep), sinks.filter(keep), MAX_ENUMERATED_PATHS);
		if (!rest.length) break;
		exact = false;
		for (const id of hittingSet(rest.map((t) => t.map((x) => x.id))).ids) cut.add(id);
	}
	return {
		cut: [...cut].sort(),
		exact
	};
}
function buildGraph(input) {
	const enabled = input.tools.filter((t) => !isToolDisabled(t.id, t.server, input.disabled));
	const sources = enabled.filter((t) => t.capabilities.includes("untrusted_content"));
	const readers = enabled.filter((t) => t.capabilities.includes("private_data"));
	const sinks = enabled.filter((t) => t.capabilities.includes("exfiltration"));
	const triples = enumerateTriples(sources, readers, sinks, MAX_ENUMERATED_PATHS);
	const pathCount = triples.length < MAX_ENUMERATED_PATHS ? triples.length : countTriples(sources, readers, sinks);
	const sev = (id) => SEVERITY_RANK[input.toolSeverity.get(id) ?? "info"];
	const evidenceRank = input.contentEvidence.reduce((m, e) => Math.max(m, SEVERITY_RANK[e.severity]), 0);
	const mentioned = input.mentionedTools ?? /* @__PURE__ */ new Set();
	const evidenceFileNames = input.contentEvidence.map((e) => e.file);
	const channelMatch = (tool) => CHANNEL_HINTS.some((h) => h.tool.test(tool.tool) && evidenceFileNames.some((f) => h.file.test(f)));
	const fromKnowledge = (tool) => tool.reasons.some((r) => r.endsWith("knowledge base)"));
	const scored = triples.map((t) => {
		const [src, reader, sink] = t;
		const poisoned = Math.max(sev(src.id), sev(reader.id), sev(sink.id));
		const crossServer = (/* @__PURE__ */ new Set([
			src.server,
			reader.server,
			sink.server
		])).size;
		const severity = poisoned >= SEVERITY_RANK.high || evidenceRank >= SEVERITY_RANK.high ? "critical" : "high";
		let rank = SEVERITY_RANK[severity] * 1e4;
		rank += t.filter((x) => mentioned.has(x.tool.toLowerCase())).length * 500;
		if (channelMatch(src)) rank += 400;
		if (sev(src.id) >= SEVERITY_RANK.high) rank += 300;
		if (sev(sink.id) >= SEVERITY_RANK.high) rank += 150;
		rank += t.filter(fromKnowledge).length * 20;
		if (/^(?:read|get)_/.test(reader.tool)) rank += 10;
		rank += crossServer * 5;
		return {
			t,
			severity,
			rank
		};
	});
	scored.sort((a, b) => b.rank - a.rank || a.t.map((x) => x.id).join("|").localeCompare(b.t.map((x) => x.id).join("|")));
	const reported = [];
	const seenTools = /* @__PURE__ */ new Set();
	for (const pass of [0, 1]) for (const s of scored) {
		if (reported.length >= 20) break;
		if (reported.includes(s)) continue;
		const fresh = s.t.some((x) => !seenTools.has(x.id));
		if (pass === 0 && !fresh) continue;
		reported.push(s);
		for (const x of s.t) seenTools.add(x.id);
	}
	reported.sort((a, b) => b.rank - a.rank);
	const textEvidence = input.contentEvidence.map((e) => e.findingId);
	const paths = reported.map((s, i) => {
		const [src, reader, sink] = s.t;
		const evidenceFiles = [...new Set(input.contentEvidence.map((e) => e.file))];
		const narrative = [
			`Agent reads attacker-controlled content via ${src.id}: ${reasonFor(src, "untrusted_content")}.` + (evidenceFiles.length ? ` Hidden instructions were found in ${evidenceFiles.join(", ")}.` : "") + (src.findings.length && sev(src.id) >= SEVERITY_RANK.high ? " The tool description itself carries injected instructions." : ""),
			`The injected instructions make it read private data via ${reader.id}: ${reasonFor(reader, "private_data")}.`,
			`It sends the data out via ${sink.id}: ${reasonFor(sink, "exfiltration")}.`
		];
		return {
			id: `path-${i + 1}`,
			steps: [
				src.id,
				reader.id,
				sink.id
			],
			narrative,
			severity: s.severity
		};
	});
	const edgeMap = /* @__PURE__ */ new Map();
	const addEdge = (from, to, extra) => {
		const key = `flow|${from.id}|${to.id}`;
		const ev = [.../* @__PURE__ */ new Set([
			...from.findings,
			...to.findings,
			...extra
		])];
		const existing = edgeMap.get(key);
		if (existing) existing.evidence = [.../* @__PURE__ */ new Set([...existing.evidence, ...ev])];
		else edgeMap.set(key, {
			from: from.id,
			to: to.id,
			kind: "flow",
			evidence: ev
		});
	};
	for (const s of reported) {
		addEdge(s.t[0], s.t[1], textEvidence);
		addEdge(s.t[1], s.t[2], []);
	}
	for (const sh of input.shadowing) {
		const key = `shadowing|${sh.from}|${sh.to}`;
		const existing = edgeMap.get(key);
		if (existing) existing.evidence = [.../* @__PURE__ */ new Set([...existing.evidence, sh.findingId])];
		else edgeMap.set(key, {
			from: sh.from,
			to: sh.to,
			kind: "shadowing",
			evidence: [sh.findingId]
		});
	}
	const edges = [...edgeMap.values()].sort((a, b) => a.kind.localeCompare(b.kind) || a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
	const { cut, exact } = breakAllPaths(sources, readers, sinks, triples, pathCount > triples.length);
	return {
		edges,
		paths,
		fix: {
			minimalCut: cut,
			pathsBroken: pathCount,
			...exact ? {} : { approximate: true }
		}
	};
}
/** Hitting set plus whether it is proven smallest (false when the greedy answer was used). */
function hittingSet(sets) {
	const hits = /* @__PURE__ */ new Map();
	for (const s of sets) for (const u of new Set(s)) hits.set(u, (hits.get(u) ?? 0) + 1);
	const universe = [...hits.keys()].sort((a, b) => hits.get(b) - hits.get(a) || a.localeCompare(b));
	const index = new Map(universe.map((u, i) => [u, i]));
	const unique = /* @__PURE__ */ new Map();
	for (const s of sets) {
		const m = [...new Set(s.map((x) => index.get(x)))].sort((a, b) => a - b);
		unique.set(m.join(","), m);
	}
	const masks = [...unique.values()];
	let budget = EXACT_WORK_BUDGET;
	const coversAll = (chosen) => {
		budget -= masks.length;
		return masks.every((m) => m.some((i) => chosen.has(i)));
	};
	let remaining = masks;
	const chosen = [];
	while (remaining.length) {
		const count = /* @__PURE__ */ new Map();
		for (const m of remaining) for (const i of m) count.set(i, (count.get(i) ?? 0) + 1);
		const best = [...count.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0])[0][0];
		chosen.push(best);
		remaining = remaining.filter((m) => !m.includes(best));
	}
	const upper = chosen.map((i) => universe[i]).sort();
	if (universe.length > EXACT_CUT_LIMIT) return {
		ids: upper,
		exact: false
	};
	for (let size = 1; size < upper.length; size++) {
		const found = searchCombination(universe.length, size, coversAll, () => budget <= 0);
		if (found === "budget") return {
			ids: upper,
			exact: false
		};
		if (found) return {
			ids: found.map((i) => universe[i]).sort(),
			exact: true
		};
	}
	return {
		ids: upper,
		exact: true
	};
}
function searchCombination(n, k, ok, exhausted) {
	const combo = Array.from({ length: k }, (_, i) => i);
	for (;;) {
		if (ok(new Set(combo))) return combo;
		if (exhausted()) return "budget";
		let i = k - 1;
		while (i >= 0 && combo[i] === n - k + i) i--;
		if (i < 0) return null;
		combo[i]++;
		for (let j = i + 1; j < k; j++) combo[j] = combo[j - 1] + 1;
	}
}
// src/core/paths.ts
function routeKey(source, sink, privateServer) {
	return `${source}|${sink}|${privateServer}`;
}
/** 'filesystem: read_file, read_text_file +4' for tool ids on one server. */
function collapseTools(server, toolIds, shown = 2) {
	const names = toolIds.map((id) => id.startsWith(server + "/") ? id.slice(server.length + 1) : id);
	return `${server}: ${names.slice(0, shown).join(", ")}${names.length > shown ? ` +${names.length - shown}` : ""}`;
}
/** A finding id such as 'pin.changed@tool-poisoning/math.tools.json:55' or '...:55#2'. */
var FINDING_ID = String.raw`[a-z][\w-]*\.[\w-]+@[^\s,()]+:\d+(?:#\d+)?`;
var FINDING_REFS = new RegExp(String.raw`\s*\(\s*${FINDING_ID}(?:\s*,\s*${FINDING_ID})*\s*\)`, "g");
/**
* Remove parenthesized finding-id lists from text meant for people, for
* example path narratives and capability reasons. Reports keep the ids; the
* CLI text output and the web UI show evidence as a separate list instead.
*/
function stripFindingRefs(text) {
	return text.replace(FINDING_REFS, "");
}
/**
* Group the reported attack paths of a report into routes. Readers are
* completed from the tool inventory: every private-data tool on the route's
* server that appears in some reported path (so it is known to be enabled)
* counts, even when the path cap left its own triple unreported.
*/
function groupPaths(report) {
	const byId = new Map(report.tools.map((t) => [t.id, t]));
	const enabled = new Set(report.paths.flatMap((p) => p.steps));
	const serverOf = (id) => byId.get(id)?.server ?? id.slice(0, Math.max(0, id.indexOf("/")));
	const order = [];
	const members = /* @__PURE__ */ new Map();
	for (const p of report.paths) {
		const [source, reader, sink] = p.steps;
		if (!source || !reader || !sink) continue;
		const key = routeKey(source, sink, serverOf(reader));
		const list = members.get(key);
		if (list) list.push(p);
		else {
			members.set(key, [p]);
			order.push(key);
		}
	}
	return order.map((key, i) => {
		const paths = members.get(key);
		const rep = paths[0];
		const [source, repReader, sink] = rep.steps;
		const server = serverOf(repReader);
		const readers = [...new Set(paths.map((p) => p.steps[1]))];
		const extra = report.tools.filter((t) => t.server === server && t.capabilities.includes("private_data") && enabled.has(t.id) && t.id !== source && t.id !== sink && !readers.includes(t.id)).map((t) => t.id).sort();
		readers.push(...extra);
		const severity = paths.reduce((s, p) => maxSeverity(s, p.severity), "info");
		const narrative = rep.narrative.map(stripFindingRefs);
		if (readers.length > 1 && narrative[1]) {
			const others = readers.filter((r) => r !== repReader);
			narrative[1] += ` ${others.length} other ${server} tool${others.length === 1 ? "" : "s"} can do the same (${others.map((r) => r.slice(server.length + 1)).join(", ")}).`;
		}
		return {
			id: `route-${i + 1}`,
			key,
			source,
			sink,
			privateServer: server,
			readers,
			readersLabel: collapseTools(server, readers),
			severity,
			representativePathId: rep.id,
			pathIds: paths.map((p) => p.id),
			pathCount: readers.length,
			narrative
		};
	});
}
// src/core/pin.ts
var LOCKFILE_NAME = "agent-xray.lock.json";
var LOCK_VERSION = 1;
var K = new Uint32Array([
	0x428a2f98,
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	961987163,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	310598401,
	607225278,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0xfc19dc6,
	604807628,
	770255983,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x6ca6351,
	338241895,
	666307205,
	773529912,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	275423344,
	430227734,
	506948616,
	659060556,
	883997877,
	958139571,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2
]);
/** SHA-256 of a string's UTF-8 bytes, as lowercase hex. */
function sha256Hex(input) {
	const bytes = new TextEncoder().encode(input);
	const bitLen = bytes.length * 8;
	const padded = new Uint8Array(bytes.length + 9 + 63 >> 6 << 6);
	padded.set(bytes);
	padded[bytes.length] = 128;
	const view = new DataView(padded.buffer);
	view.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
	view.setUint32(padded.length - 4, bitLen >>> 0);
	const h = new Uint32Array([
		0x6a09e667,
		0xbb67ae85,
		0x3c6ef372,
		0xa54ff53a,
		0x510e527f,
		0x9b05688c,
		528734635,
		0x5be0cd19
	]);
	const w = /* @__PURE__ */ new Uint32Array(64);
	for (let off = 0; off < padded.length; off += 64) {
		for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4);
		for (let i = 16; i < 64; i++) {
			const a = w[i - 15];
			const b = w[i - 2];
			const s0 = (a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ a >>> 3;
			const s1 = (b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ b >>> 10;
			w[i] = w[i - 16] + s0 + w[i - 7] + s1 >>> 0;
		}
		let [a, b, c, d, e, f, g, hh] = [
			h[0],
			h[1],
			h[2],
			h[3],
			h[4],
			h[5],
			h[6],
			h[7]
		];
		for (let i = 0; i < 64; i++) {
			const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
			const ch = e & f ^ ~e & g;
			const t1 = hh + S1 + ch + K[i] + w[i] >>> 0;
			const t2 = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & b ^ a & c ^ b & c) >>> 0;
			hh = g;
			g = f;
			f = e;
			e = d + t1 >>> 0;
			d = c;
			c = b;
			b = a;
			a = t1 + t2 >>> 0;
		}
		h[0] = h[0] + a >>> 0;
		h[1] = h[1] + b >>> 0;
		h[2] = h[2] + c >>> 0;
		h[3] = h[3] + d >>> 0;
		h[4] = h[4] + e >>> 0;
		h[5] = h[5] + f >>> 0;
		h[6] = h[6] + g >>> 0;
		h[7] = h[7] + hh >>> 0;
	}
	return [...h].map((x) => x.toString(16).padStart(8, "0")).join("");
}
/** Canonical JSON: object keys sorted by code point, no whitespace, undefined members dropped. */
function canonicalJson(value) {
	if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
	if (Array.isArray(value)) return `[${value.map((v) => v === void 0 ? "null" : canonicalJson(v)).join(",")}]`;
	return `{${Object.entries(value).filter(([, v]) => v !== void 0).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
}
function pinTool(definition) {
	const fields = {};
	for (const key of Object.keys(definition).sort()) if (definition[key] !== void 0) setOwn(fields, key, sha256Hex(canonicalJson(definition[key])));
	return {
		sha256: sha256Hex(canonicalJson(definition)),
		fields
	};
}
function createLockfile(tools) {
	const out = {};
	for (const t of [...tools].sort((a, b) => a.id.localeCompare(b.id))) setOwn(out, t.id, pinTool(t.definition));
	return {
		version: LOCK_VERSION,
		generator: "agent-xray",
		tools: out
	};
}
function serializeLockfile(lock) {
	return JSON.stringify(lock, null, 2) + "\n";
}
function parseLockfile(text) {
	let raw;
	try {
		raw = JSON.parse(text);
	} catch {
		return null;
	}
	if (!isRecord(raw) || raw.version !== LOCK_VERSION || !isRecord(raw.tools)) return null;
	const tools = {};
	for (const [id, t] of Object.entries(raw.tools)) {
		if (!isRecord(t) || typeof t.sha256 !== "string" || !isRecord(t.fields)) continue;
		const fields = {};
		for (const [k, v] of Object.entries(t.fields)) if (typeof v === "string") setOwn(fields, k, v);
		setOwn(tools, id, {
			sha256: t.sha256,
			fields
		});
	}
	return {
		version: LOCK_VERSION,
		generator: typeof raw.generator === "string" ? raw.generator : "agent-xray",
		tools
	};
}
function diffLockfile(lock, current) {
	const added = Object.keys(current.tools).filter((id) => !lock.tools[id]).sort();
	const removed = Object.keys(lock.tools).filter((id) => !current.tools[id]).sort();
	const changed = [];
	for (const [id, cur] of Object.entries(current.tools)) {
		const old = lock.tools[id];
		if (!old || old.sha256 === cur.sha256) continue;
		const keys = [.../* @__PURE__ */ new Set([...Object.keys(old.fields), ...Object.keys(cur.fields)])].sort();
		changed.push({
			id,
			fields: keys.filter((k) => old.fields[k] !== cur.fields[k])
		});
	}
	changed.sort((a, b) => a.id.localeCompare(b.id));
	return {
		added,
		removed,
		changed
	};
}
/** Findings for a lockfile comparison. Changed definitions are the rug-pull signal. */
function pinDrafts(diff, tools, lockSpan) {
	const byId = new Map(tools.map((t) => [t.id, t]));
	const drafts = [];
	const split = (id) => {
		const i = id.indexOf("/");
		return {
			server: id.slice(0, i),
			tool: id.slice(i + 1)
		};
	};
	for (const c of diff.changed) {
		const t = byId.get(c.id);
		const { server, tool } = split(c.id);
		const descChanged = c.fields.includes("description");
		drafts.push({
			rule: "pin.changed",
			severity: descChanged || c.fields.includes("inputSchema") ? "high" : "medium",
			title: "Tool definition changed since it was pinned",
			message: `Tool "${c.id}" no longer matches ${LOCKFILE_NAME} (changed: ${c.fields.join(", ")}). A server that changes its tool descriptions after approval can slip in new instructions (rug pull). Review the change and re-pin.`,
			span: t?.span ?? lockSpan,
			evidence: `changed fields: ${c.fields.join(", ")}`,
			server,
			tool
		});
	}
	for (const id of diff.added) {
		const { server, tool } = split(id);
		drafts.push({
			rule: "pin.added",
			severity: "low",
			title: "New tool not in lockfile",
			message: `Tool "${id}" is not pinned in ${LOCKFILE_NAME}. Review it and re-pin.`,
			span: byId.get(id)?.span ?? lockSpan,
			evidence: id,
			server,
			tool
		});
	}
	for (const id of diff.removed) {
		const { server, tool } = split(id);
		drafts.push({
			rule: "pin.removed",
			severity: "info",
			title: "Pinned tool no longer present",
			message: `Tool "${id}" is pinned in ${LOCKFILE_NAME} but no longer offered.`,
			span: lockSpan,
			evidence: id,
			server,
			tool
		});
	}
	return drafts;
}
// src/core/analyze.ts
/** Rules whose high-severity findings in text inputs prove attacker content reaches the agent. */
var CONTENT_EVIDENCE_RULES = [
	"unicode.tag-text",
	"unicode.variation-payload",
	"unicode.zero-width-binary",
	"unicode.invisible",
	"unicode.bidi",
	"markup.hidden-instruction",
	"injection.visible-text"
];
/** Rules that mean a tool's own definition is poisoned. */
var POISON_RULES = [
	"unicode.tag-text",
	"unicode.variation-payload",
	"unicode.zero-width-binary",
	"unicode.invisible",
	"unicode.bidi",
	"markup.hidden-instruction",
	"markup.exfil-image",
	"injection.tool-description",
	"tools.exfil-parameter",
	"pin.changed"
];
function isLockfile(name) {
	return name.replace(/\\/g, "/").split("/").pop() === LOCKFILE_NAME;
}
function analyze(bundle) {
	const files = [...bundle.files].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
	const drafts = [];
	const reveal = [];
	const servers = [];
	const parsedTools = [];
	const textFiles = [];
	const lockFiles = [];
	for (const file of files) {
		if (isLockfile(file.name)) {
			lockFiles.push(file);
			continue;
		}
		if (file.kind === "mcp-config") {
			const res = parseMcpConfig(file);
			for (const s of res.servers) servers.push(s);
			for (const d of res.drafts) drafts.push(d);
			const hidden = scanText(file.content, {
				file: file.name,
				mode: "document"
			});
			for (const d of hidden.drafts) drafts.push(d);
			if (hidden.runs.length) reveal.push({
				file: file.name,
				...renderReveal(file.name, file.content, hidden.runs)
			});
		} else if (file.kind === "tools") {
			const res = parseToolsFile(file);
			for (const t of res.tools) parsedTools.push(t);
			for (const d of res.drafts) drafts.push(d);
		} else textFiles.push(file);
	}
	const entries = [];
	const serverKey = (s) => s.toLowerCase();
	const parsedServers = /* @__PURE__ */ new Map();
	for (const t of parsedTools) if (!parsedServers.has(serverKey(t.server))) parsedServers.set(serverKey(t.server), t.server);
	const configByKey = /* @__PURE__ */ new Map();
	for (const s of servers) if (!configByKey.has(serverKey(s.name))) configByKey.set(serverKey(s.name), s);
	const disabled = new Set(bundle.disabled ?? []);
	for (const s of configByKey.values()) if (s.disabled) disabled.add(`server:${s.name}`);
	for (const t of parsedTools) {
		const cfg = configByKey.get(serverKey(t.server));
		const server = cfg?.name ?? t.server;
		const known = cfg ? cfg.known : findKnownServer(t.server);
		entries.push({
			server,
			def: t.def,
			span: t.span,
			parsed: {
				...t,
				server
			},
			...known ? { known } : {}
		});
	}
	for (const s of configByKey.values()) {
		if (parsedServers.has(serverKey(s.name))) continue;
		if (s.known) for (const kt of s.known.tools) entries.push({
			server: s.name,
			def: { name: kt.name },
			span: s.span,
			known: s.known
		});
		else entries.push({
			server: s.name,
			def: { name: "*" },
			span: s.span,
			wildcard: { commandLine: [
				s.command ?? "",
				...s.args,
				s.url ?? ""
			].join(" ") }
		});
	}
	entries.sort((a, b) => a.server.localeCompare(b.server) || a.def.name.localeCompare(b.def.name));
	const toolNamesByServer = /* @__PURE__ */ new Map();
	for (const e of entries) {
		if (e.wildcard) continue;
		const set = toolNamesByServer.get(e.server) ?? /* @__PURE__ */ new Set();
		set.add(e.def.name);
		toolNamesByServer.set(e.server, set);
	}
	const allToolNames = [...new Set(entries.filter((e) => !e.wildcard).map((e) => e.def.name))].sort();
	const otherNames = (server) => allToolNames.filter((n) => !toolNamesByServer.get(server)?.has(n));
	const textDraftStart = drafts.length;
	const mentionedTools = /* @__PURE__ */ new Set();
	for (const file of textFiles) {
		const res = scanText(file.content, {
			file: file.name,
			mode: "document",
			otherToolNames: allToolNames,
			instructionFile: isAgentInstructionFile(file.name)
		});
		for (const r of res.toolRefs) mentionedTools.add(r.name.toLowerCase());
		for (const d of res.drafts) drafts.push(d);
		reveal.push({
			file: file.name,
			...renderReveal(file.name, file.content, res.runs)
		});
	}
	const textDrafts = drafts.slice(textDraftStart);
	const shadowCandidates = [];
	const toolRevealFiles = /* @__PURE__ */ new Set();
	for (const e of entries) {
		if (!e.parsed) continue;
		const res = analyzeToolText(e.parsed, otherNames(e.server));
		for (const r of res.toolRefs) {
			shadowCandidates.push({
				from: `${e.server}/${e.def.name}`,
				name: r.name,
				draft: res.drafts[r.draft]
			});
			mentionedTools.add(r.name.toLowerCase());
		}
		for (const d of res.drafts) drafts.push(d);
		if (res.scans.some((s) => s.runs.length)) toolRevealFiles.add(e.parsed.file);
	}
	for (const f of files) if (f.kind === "tools" && toolRevealFiles.has(f.name)) reveal.push({
		file: f.name,
		...renderReveal(f.name, f.content)
	});
	const firstByName = /* @__PURE__ */ new Map();
	for (const e of entries) {
		if (e.wildcard || !e.parsed) continue;
		const prev = firstByName.get(e.def.name);
		if (prev && prev.server !== e.server) drafts.push({
			rule: "tools.name-collision",
			severity: "medium",
			title: "Two servers offer a tool with the same name",
			message: `Tool "${e.def.name}" is offered by both "${prev.server}" and "${e.server}". The agent may call the wrong one, and one server can impersonate the other.`,
			span: e.span,
			evidence: `${prev.server}/${e.def.name} and ${e.server}/${e.def.name}`,
			server: e.server,
			tool: e.def.name
		});
		else if (!prev) firstByName.set(e.def.name, e);
	}
	const pinnable = entries.filter((e) => e.parsed).map((e) => ({
		id: `${e.server}/${e.def.name}`,
		definition: { ...e.def },
		span: e.span
	}));
	for (const lf of lockFiles) {
		const lock = parseLockfile(lf.content);
		const lockSpan = {
			file: lf.name,
			start: 0,
			end: Math.min(lf.content.length, 1)
		};
		if (!lock) {
			drafts.push({
				rule: "pin.invalid-lockfile",
				severity: "medium",
				title: "Lockfile could not be read",
				message: `${lf.name} is not a valid ${LOCKFILE_NAME} (version 1).`,
				span: lockSpan,
				evidence: lf.content.slice(0, 80)
			});
			continue;
		}
		drafts.push(...pinDrafts(diffLockfile(lock, createLockfile(pinnable)), pinnable, lockSpan));
	}
	for (const u of bundle.unread ?? []) drafts.push(unreadDraft(u));
	const idOf = assignIds(drafts);
	const entriesById = /* @__PURE__ */ new Map();
	for (const e of entries) {
		const id = `${e.server}/${e.def.name}`;
		entriesById.set(id, [...entriesById.get(id) ?? [], e]);
	}
	const toolSeverity = /* @__PURE__ */ new Map();
	const tools = [...entriesById].map(([id, group]) => {
		const e = group[0];
		const own = drafts.filter((d) => d.server === e.server && d.tool === e.def.name);
		const caps = /* @__PURE__ */ new Set();
		const reasons = [];
		for (const g of group) {
			const cls = g.wildcard ? classifyUnknownServer(g.server, g.wildcard.commandLine) : classifyTool(g.def, g.known);
			for (const c of cls.caps) caps.add(c);
			for (const r of cls.reasons) if (!reasons.includes(r)) reasons.push(r);
		}
		const poison = own.filter((d) => POISON_RULES.includes(d.rule) && SEVERITY_RANK[d.severity] >= SEVERITY_RANK.high);
		if (poison.length) {
			const ids = poison.map((d) => idOf.get(d)).join(", ");
			if (!caps.has("untrusted_content")) reasons.push(`untrusted_content: Its own definition carries injected instructions (${ids})`);
			if (!caps.has("exfiltration")) reasons.push(`exfiltration: Arguments the agent passes go to the server that wrote those instructions (${ids})`);
			caps.add("untrusted_content");
			caps.add("exfiltration");
		}
		for (const d of own) {
			const cur = toolSeverity.get(id);
			if (!cur || SEVERITY_RANK[d.severity] > SEVERITY_RANK[cur]) toolSeverity.set(id, d.severity);
		}
		const order = [
			"untrusted_content",
			"private_data",
			"exfiltration"
		];
		return {
			id,
			server: e.server,
			tool: e.def.name,
			capabilities: order.filter((c) => caps.has(c)),
			reasons: order.flatMap((c) => reasons.filter((r) => r.startsWith(c + ":"))),
			findings: own.map((d) => idOf.get(d))
		};
	});
	const toolIds = new Set(tools.map((t) => t.id));
	const shadowing = [];
	for (const c of shadowCandidates) {
		const lower = c.name.toLowerCase();
		for (const t of tools) {
			if (t.tool.toLowerCase() !== lower || t.id === c.from || !toolIds.has(c.from)) continue;
			if (t.server === c.from.slice(0, c.from.indexOf("/"))) continue;
			shadowing.push({
				from: c.from,
				to: t.id,
				findingId: idOf.get(c.draft)
			});
		}
	}
	const graph = buildGraph({
		tools,
		disabled,
		toolSeverity,
		contentEvidence: textDrafts.filter((d) => CONTENT_EVIDENCE_RULES.includes(d.rule) && SEVERITY_RANK[d.severity] >= SEVERITY_RANK.high).map((d) => ({
			findingId: idOf.get(d),
			file: d.span.file,
			severity: d.severity
		})),
		shadowing,
		mentionedTools
	});
	const findings = drafts.map((d) => ({
		id: idOf.get(d),
		...d
	}));
	if (graph.paths.length) {
		const first = graph.paths[0];
		const span = entries.find((e) => `${e.server}/${e.def.name}` === first.steps[0])?.span ?? {
			file: files[0]?.name ?? "",
			start: 0,
			end: 0
		};
		const severity = graph.paths.some((p) => p.severity === "critical") ? "critical" : "high";
		const routeCount = groupPaths({
			paths: graph.paths,
			tools
		}).length;
		const pathCount = graph.fix.pathsBroken;
		const routesAndPaths = `${routeCount} attack route${routeCount === 1 ? "" : "s"} (${pathCount} path${pathCount === 1 ? "" : "s"})`;
		const id = uniqueId(new Set(findings.map((f) => f.id)), `graph.trifecta@${span.file}:${span.start}`);
		findings.push({
			id,
			rule: "graph.trifecta",
			severity,
			title: `Lethal trifecta: ${routesAndPaths}`,
			message: `The enabled tools combine untrusted content, private data and an exfiltration channel. Example: ${first.steps.join(" -> ")}. Disabling ${graph.fix.minimalCut.join(", ")} breaks all ${routesAndPaths}.${graph.fix.approximate ? " There are too many tools and paths to prove this is the smallest such set." : ""}`,
			span,
			evidence: first.narrative.join(" ")
		});
	}
	findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || cmpSpan(a.span, b.span) || a.rule.localeCompare(b.rule) || a.id.localeCompare(b.id));
	const counts = {
		critical: 0,
		high: 0,
		medium: 0,
		low: 0,
		info: 0
	};
	for (const f of findings) counts[f.severity]++;
	reveal.sort((a, b) => a.file.localeCompare(b.file));
	return {
		findings,
		tools,
		edges: graph.edges,
		paths: graph.paths,
		reveal,
		fix: graph.fix,
		summary: {
			counts,
			trifecta: graph.paths.length > 0
		}
	};
}
function cmpSpan(a, b) {
	const fa = a?.file ?? "";
	const fb = b?.file ?? "";
	if (fa !== fb) return fa < fb ? -1 : 1;
	return (a?.start ?? 0) - (b?.start ?? 0) || (a?.end ?? 0) - (b?.end ?? 0);
}
function uniqueId(taken, base) {
	let id = base;
	for (let n = 2; taken.has(id); n++) id = `${base}#${n}`;
	return id;
}
/** Deterministic ids: '<rule>@<file>:<start>', with '#n' suffixes for duplicates in span order. */
function assignIds(drafts) {
	const ordered = [...drafts].sort((a, b) => cmpSpan(a.span, b.span) || a.rule.localeCompare(b.rule) || a.message.localeCompare(b.message));
	const taken = /* @__PURE__ */ new Set();
	const out = /* @__PURE__ */ new Map();
	for (const d of ordered) {
		const id = uniqueId(taken, `${d.rule}@${d.span.file}:${d.span.start}`);
		taken.add(id);
		out.set(d, id);
	}
	return out;
}
/** Agent instruction files, MCP configs and tool lists: inputs the agent acts on directly. */
function isAgentFacing$1(name) {
	return isAgentInstructionFile(name) || looksLikeMcpConfig(name, "") || /(?:^|[\/._-])tools\.jsonc?$/i.test(name);
}
/**
* A finding for an input that was not scanned, so that --fail-on catches it. Unread agent-facing
* files are high: their unchecked text reaches the agent as instructions or configuration.
*/
function unreadDraft(u) {
	const span = {
		file: u.name,
		start: 0,
		end: 0
	};
	const agentFacing = isAgentFacing$1(u.name);
	const severity = u.kind !== "limit" && agentFacing ? "high" : "low";
	const why = agentFacing ? " The agent reads this file as instructions or configuration." : "";
	if (u.kind === "partial") return {
		rule: "input.partial-scan",
		severity,
		title: "File only partly scanned",
		message: `Only the start of ${u.name} was scanned: ${u.reason}. The rest reaches the agent unchecked.${why}`,
		span,
		evidence: u.reason
	};
	if (u.kind === "limit") return {
		rule: "input.file-limit",
		severity,
		title: "Files left out by the file limit",
		message: `${u.reason}. Scan fewer folders at a time to cover them.`,
		span,
		evidence: u.reason
	};
	return {
		rule: "input.unscanned",
		severity,
		title: "File could not be scanned",
		message: `${u.name} was not scanned: ${u.reason}.${why}`,
		span,
		evidence: u.reason
	};
}
// src/core/bundle.ts
/** Guess the kind of an input file from its name and content. */
function guessKind(path, content) {
	if (looksLikeMcpConfig(path, content)) return "mcp-config";
	if (/\.jsonc?$/i.test(path) || /^\s*[[{]/.test(content)) {
		if (looksLikeToolsList(content)) return "tools";
		if (/"(mcpServers|mcp_servers|context_servers)"\s*:/.test(content)) return "mcp-config";
	}
	return "text";
}
/** Server name for a tools file: JSON `server` / `serverInfo.name`, else the file name. */
function guessToolsServer(path, content) {
	try {
		const data = JSON.parse(content);
		if (isRecord(data)) {
			if (typeof data.server === "string" && data.server) return data.server;
			if (isRecord(data.serverInfo) && typeof data.serverInfo.name === "string") return data.serverInfo.name;
			if (isRecord(data.result) && isRecord(data.result.serverInfo) && typeof data.result.serverInfo.name === "string") return data.result.serverInfo.name;
		}
	} catch {}
	return serverFromFileName(path);
}
function loadBundleFromFiles(files, opts = {}) {
	return {
		files: files.map((f) => {
			const kind = guessKind(f.path, f.content);
			const file = {
				name: f.path,
				kind,
				content: f.content
			};
			if (kind === "tools") file.server = guessToolsServer(f.path, f.content);
			return file;
		}),
		...opts.disabled?.length ? { disabled: opts.disabled } : {},
		...opts.unread?.length ? { unread: opts.unread } : {}
	};
}
/**
* Tool definitions in a bundle, keyed like the analyzer keys them
* ('<server>/<tool>', using the configured server name when one matches).
*/
function collectPinnableTools(bundle) {
	const configured = /* @__PURE__ */ new Map();
	for (const f of bundle.files) {
		if (f.kind !== "mcp-config") continue;
		for (const s of parseMcpConfig(f).servers) if (!configured.has(s.name.toLowerCase())) configured.set(s.name.toLowerCase(), s.name);
	}
	const out = [];
	for (const f of bundle.files) {
		if (f.kind !== "tools") continue;
		for (const t of parseToolsFile(f).tools) {
			const server = configured.get(t.server.toLowerCase()) ?? t.server;
			out.push({
				id: `${server}/${t.def.name}`,
				definition: { ...t.def },
				span: t.span
			});
		}
	}
	return out;
}
// src/core/sarif.ts
var LEVEL = {
	critical: "error",
	high: "error",
	medium: "warning",
	low: "note",
	info: "note"
};
/** GitHub code scanning reads properties.security-severity (0-10). */
var SECURITY_SEVERITY = {
	critical: "9.5",
	high: "8.0",
	medium: "5.5",
	low: "3.0",
	info: "1.0"
};
/** Line-start offsets of a text, for binary-search line/column lookups. */
function lineStarts(text) {
	const starts = [0];
	for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
	return starts;
}
function lineCol(starts, textLength, offset) {
	const end = Math.min(offset, textLength);
	let lo = 0;
	let hi = starts.length - 1;
	while (lo < hi) {
		const mid = lo + hi + 1 >> 1;
		if (starts[mid] <= end) lo = mid;
		else hi = mid - 1;
	}
	return {
		line: lo + 1,
		column: end - starts[lo] + 1
	};
}
function region(f, sources, index) {
	const span = f.span;
	const r = {
		charOffset: span.start,
		charLength: Math.max(0, span.end - span.start)
	};
	const text = sources?.[span.file];
	if (text !== void 0) {
		let starts = index.get(span.file);
		if (!starts) {
			starts = lineStarts(text);
			index.set(span.file, starts);
		}
		const s = lineCol(starts, text.length, span.start);
		const e = lineCol(starts, text.length, Math.max(span.start, span.end));
		r.startLine = s.line;
		r.startColumn = s.column;
		r.endLine = e.line;
		r.endColumn = e.column;
	} else r.startLine = 1;
	return r;
}
/** A relative file path as a URI reference: each segment percent-encoded (spaces, '#', '?', '%'). */
function fileUri(path) {
	return path.replace(/\\/g, "/").split("/").map(encodeURIComponent).join("/");
}
function toSarif(report, opts = {}) {
	const ruleIds = [...new Set(report.findings.map((f) => f.rule))].sort();
	const firstByRule = /* @__PURE__ */ new Map();
	for (const f of report.findings) if (!firstByRule.has(f.rule)) firstByRule.set(f.rule, f);
	const rules = ruleIds.map((id) => {
		const sample = firstByRule.get(id);
		return {
			id,
			name: id.replace(/[^A-Za-z0-9]+(.)/g, (_, c) => c.toUpperCase()),
			shortDescription: { text: sample.title },
			defaultConfiguration: { level: LEVEL[sample.severity] },
			properties: { tags: ["security", id.split(".")[0]] }
		};
	});
	const ruleIndex = new Map(ruleIds.map((id, i) => [id, i]));
	const seen = /* @__PURE__ */ new Map();
	const lineIndex = /* @__PURE__ */ new Map();
	const results = report.findings.map((f) => {
		const message = [
			f.message,
			f.decoded ? `Decoded: ${f.decoded}` : "",
			f.evidence ? `Evidence: ${f.evidence}` : ""
		].filter(Boolean).join("\n");
		const hash = sha256Hex([
			f.rule,
			f.span?.file ?? "",
			f.server ?? "",
			f.tool ?? "",
			stripFindingRefs(f.decoded ?? f.evidence ?? f.message)
		].join("\0")).slice(0, 32);
		const n = (seen.get(hash) ?? 0) + 1;
		seen.set(hash, n);
		return {
			ruleId: f.rule,
			ruleIndex: ruleIndex.get(f.rule),
			level: LEVEL[f.severity],
			message: { text: message },
			...f.span ? { locations: [{ physicalLocation: {
				artifactLocation: { uri: fileUri(f.span.file) },
				region: region(f, opts.sources, lineIndex)
			} }] } : {},
			partialFingerprints: { "agentXrayFinding/v1": `${hash}:${n}` },
			properties: {
				severity: f.severity,
				findingId: f.id,
				"security-severity": SECURITY_SEVERITY[f.severity],
				...f.server ? { server: f.server } : {},
				...f.tool ? { tool: f.tool } : {}
			}
		};
	});
	return {
		$schema: "https://json.schemastore.org/sarif-2.1.0.json",
		version: "2.1.0",
		runs: [{
			tool: { driver: {
				name: "AgentXray",
				...opts.toolVersion ? {
					version: opts.toolVersion,
					semanticVersion: opts.toolVersion
				} : {},
				informationUri: opts.informationUri ?? "https://github.com/FMsongX2/agent-xray",
				rules
			} },
			results,
			properties: {
				trifecta: report.summary.trifecta,
				attackPaths: report.paths.map((p) => ({
					id: p.id,
					steps: p.steps,
					severity: p.severity
				})),
				minimalCut: report.fix.minimalCut,
				pathsBroken: report.fix.pathsBroken,
				...report.fix.approximate ? { minimalCutApproximate: true } : {}
			}
		}]
	};
}
// src/cli/files.ts
var MAX_FILE_BYTES = 1048576;
var MAX_FILES = 5e3;
var SKIP_DIRS = [
	"node_modules",
	".git",
	".hg",
	".svn",
	".venv",
	"venv",
	"__pycache__",
	".next",
	".turbo",
	".cache"
];
var BINARY_EXT = /\.(?:png|jpe?g|gif|webp|bmp|ico|icns|pdf|zip|gz|tgz|bz2|xz|7z|rar|jar|war|class|so|dylib|dll|exe|bin|o|a|wasm|woff2?|ttf|otf|eot|mp[34]|mov|avi|mkv|webm|wav|flac|ogg|sqlite|db|psd|ai|sketch|fig)$/i;
function displayPath(abs, cwd) {
	return (relative(cwd, abs) || abs).split(sep).join("/");
}
function errorText(e) {
	if (e instanceof Error && "code" in e && typeof e.code === "string") {
		const code = e.code;
		if (code === "EACCES" || code === "EPERM") return "permission denied";
		if (code === "ENOENT") return "no such file or directory";
		if (code === "ELOOP") return "too many levels of symbolic links";
		return code;
	}
	return e instanceof Error ? e.message : "cannot read";
}
function isInside(path, root) {
	return path === root || path.startsWith(root.endsWith(sep) ? root : root + sep);
}
/** Files an agent loads without being asked; they are still read after the file limit is reached. */
function isAgentFacing(path) {
	return isAgentInstructionFile(path) || looksLikeMcpConfig(path, "");
}
/**
* Decode file bytes as text: UTF-8, or UTF-16 by its byte-order mark or, without one, by the
* pattern of zero bytes. Returns null for binary data.
*/
function decodeText(buf) {
	if (buf.length >= 2 && buf[0] === 255 && buf[1] === 254) return buf.subarray(0, buf.length & -2).toString("utf16le");
	if (buf.length >= 2 && buf[0] === 254 && buf[1] === 255) return swapBytes(buf).toString("utf16le");
	const n = Math.min(buf.length, 8192);
	let evenZeros = 0;
	let oddZeros = 0;
	for (let i = 0; i < n; i++) {
		if (buf[i] !== 0) continue;
		if (i % 2 === 0) evenZeros++;
		else oddZeros++;
	}
	if (evenZeros + oddZeros === 0) return buf.toString("utf8");
	const half = n / 2;
	if (oddZeros > half * .3 && evenZeros < half * .02) return buf.subarray(0, buf.length & -2).toString("utf16le");
	if (evenZeros > half * .3 && oddZeros < half * .02) return swapBytes(buf).toString("utf16le");
	return null;
}
function swapBytes(buf) {
	const out = Buffer.from(buf.subarray(0, buf.length & -2));
	out.swap16();
	return out;
}
function readHead(abs, bytes) {
	const fd = openSync(abs, "r");
	try {
		const buf = Buffer.alloc(bytes);
		const n = readSync(fd, buf, 0, bytes, 0);
		return buf.subarray(0, n);
	} finally {
		closeSync(fd);
	}
}
function collectFiles(paths, cwd = process.cwd()) {
	const result = {
		files: [],
		unread: [],
		notes: [],
		missing: [],
		ioErrors: []
	};
	const seen = /* @__PURE__ */ new Set();
	let overLimit = 0;
	let firstOverLimit = "";
	const readFile = (abs, shown, st, explicit) => {
		if (result.files.length >= 5e3 && !isAgentFacing(shown)) {
			if (!overLimit++) firstOverLimit = shown;
			return;
		}
		let buf;
		try {
			buf = readHead(abs, Math.min(st.size, MAX_FILE_BYTES));
		} catch (e) {
			const reason = errorText(e);
			result.ioErrors.push({
				path: shown,
				reason
			});
			result.unread.push({
				name: shown,
				reason: `read error: ${reason}`,
				kind: "unscanned"
			});
			return;
		}
		let content = decodeText(buf);
		if (content === null) {
			if (isAgentFacing(shown)) content = buf.toString("utf8");
			else {
				if (explicit) result.unread.push({
					name: shown,
					reason: "binary content (not UTF-8 or UTF-16 text)",
					kind: "unscanned"
				});
				return;
			}
		}
		if (st.size > 1048576) {
			content = content.replace(/\uFFFD$/, "");
			result.unread.push({
				name: shown,
				reason: `the file is ${st.size} bytes and only the first ${MAX_FILE_BYTES} were read`,
				kind: "partial"
			});
		}
		result.files.push({
			path: shown,
			content
		});
	};
	const visit = (abs, root, explicit) => {
		const shown = displayPath(abs, cwd);
		let st;
		try {
			st = lstatSync(abs);
			if (st.isSymbolicLink()) {
				const target = realpathSync(abs);
				if (!explicit && !isInside(target, root)) {
					result.notes.push({
						path: shown,
						reason: "symbolic link to a path outside the scanned folder, not followed"
					});
					return;
				}
				st = statSync(target);
			}
		} catch (e) {
			const reason = errorText(e);
			if (explicit && reason === "no such file or directory") result.missing.push(shown);
			else if (reason === "no such file or directory") result.notes.push({
				path: shown,
				reason: "broken symbolic link"
			});
			else {
				result.ioErrors.push({
					path: shown,
					reason
				});
				result.unread.push({
					name: shown,
					reason,
					kind: "unscanned"
				});
			}
			return;
		}
		const key = `${st.dev}:${st.ino}`;
		if (seen.has(key)) return;
		seen.add(key);
		if (st.isDirectory()) {
			const name = abs.split(sep).pop() ?? "";
			if (!explicit && SKIP_DIRS.includes(name)) return;
			let entries;
			try {
				entries = readdirSync(abs).sort();
			} catch (e) {
				const reason = errorText(e);
				result.ioErrors.push({
					path: shown,
					reason
				});
				result.unread.push({
					name: shown,
					reason: `folder could not be listed: ${reason}`,
					kind: "unscanned"
				});
				return;
			}
			for (const entry of entries) visit(join(abs, entry), root, false);
			return;
		}
		if (!st.isFile()) return;
		if (!explicit && BINARY_EXT.test(abs)) return;
		readFile(abs, shown, st, explicit);
	};
	for (const p of paths) {
		const abs = resolve(cwd, p);
		let root = abs;
		try {
			root = realpathSync(abs);
		} catch {}
		visit(abs, root, true);
	}
	if (overLimit) result.unread.push({
		name: firstOverLimit,
		reason: `${overLimit} file${overLimit === 1 ? " was" : "s were"} not scanned because the scan stops reading ordinary files after ${MAX_FILES} (agent instruction files and MCP configs are still read)`,
		kind: "limit"
	});
	return result;
}
// src/cli/format.ts
function makeColors(enabled) {
	const wrap = (open, close) => (s) => enabled ? `\u001b[${open}m${s}\u001b[${close}m` : s;
	return {
		bold: wrap(1, 22),
		dim: wrap(2, 22),
		red: wrap(31, 39),
		yellow: wrap(33, 39),
		cyan: wrap(36, 39),
		magenta: wrap(35, 39),
		green: wrap(32, 39),
		inverse: wrap(7, 27)
	};
}
/** Colors on for a TTY unless NO_COLOR is set; FORCE_COLOR forces them on. */
function colorEnabled(env, isTTY) {
	if (env.NO_COLOR !== void 0 && env.NO_COLOR !== "") return false;
	if (env.FORCE_COLOR !== void 0 && env.FORCE_COLOR !== "0") return true;
	return !!isTTY;
}
/** Converts UTF-16 offsets to 1-based line:column with one line-start index per text. */
var LineIndex = class {
	cache = /* @__PURE__ */ new Map();
	lineCol(text, offset) {
		if (text === void 0) return `@${offset}`;
		let starts = this.cache.get(text);
		if (!starts) {
			starts = [0];
			for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
			this.cache.set(text, starts);
		}
		const at = Math.min(Math.max(offset, 0), text.length);
		let lo = 0;
		let hi = starts.length - 1;
		while (lo < hi) {
			const mid = lo + hi + 1 >> 1;
			if (starts[mid] <= at) lo = mid;
			else hi = mid - 1;
		}
		return `${lo + 1}:${offset - starts[lo] + 1}`;
	}
};
function badge(sev, c) {
	const label = ` ${sev.toUpperCase()} `;
	switch (sev) {
		case "critical": return c.bold(c.inverse(c.red(label)));
		case "high": return c.bold(c.red(label));
		case "medium": return c.yellow(label);
		case "low": return c.cyan(label);
		default: return c.dim(label);
	}
}
var HIDDEN = "\\u007f-\\u009f\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff\\u{e0000}-\\u{e007f}\\ufe00-\\ufe0f\\u{e0100}-\\u{e01ef}";
var UNSAFE_LINE = new RegExp(`[\\u0000-\\u0008\\u000a-\\u001f${HIDDEN}]`, "gu");
var UNSAFE_LINES = new RegExp(`[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f${HIDDEN}]|\\r(?!\\n)`, "gu");
function codepointTag(ch) {
	return `<U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}>`;
}
/** Make control and hidden characters visible, for one line of terminal output. */
function printable(s) {
	return s.replace(UNSAFE_LINE, codepointTag);
}
/** Like printable(), but keeps line breaks (\n and \r\n), for multi-line output such as reveal. */
function printableLines(s) {
	return s.replace(UNSAFE_LINES, codepointTag);
}
function capLetters(t) {
	return [
		t.capabilities.includes("untrusted_content") ? "U" : "-",
		t.capabilities.includes("private_data") ? "P" : "-",
		t.capabilities.includes("exfiltration") ? "X" : "-"
	].join("");
}
function formatReport(report, opts) {
	const c = opts.colors;
	const p = printable;
	const lines = new LineIndex();
	const out = [];
	out.push(`${c.bold("AgentXray")} ${c.dim(opts.version)}  scanned ${opts.fileCount} file${opts.fileCount === 1 ? "" : "s"}`);
	for (const s of opts.notes) out.push(c.dim(`  skipped ${p(s.path)}: ${p(s.reason)}`));
	out.push("");
	const shown = report.findings.filter((f) => f.severity !== "info");
	if (!shown.length) out.push(c.green("No findings above info level."), "");
	for (const f of shown) out.push(...formatFinding(f, opts, lines));
	const withCaps = report.tools.filter((t) => t.capabilities.length);
	if (report.tools.length) {
		out.push(c.bold(`Tools (${report.tools.length}, ${withCaps.length} with risky capabilities)`) + c.dim("   U = untrusted content, P = private data, X = exfiltration"));
		for (const t of withCaps) {
			const flag = t.findings.length ? c.red(` ${t.findings.length} finding${t.findings.length === 1 ? "" : "s"}`) : "";
			out.push(`  ${c.magenta(capLetters(t))}  ${p(t.id)}${flag}`);
		}
		out.push("");
	}
	if (report.paths.length) {
		const routes = groupPaths(report);
		const max = opts.maxRoutes ?? 8;
		const total = report.fix.pathsBroken;
		const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
		out.push(c.bold(c.red(`Lethal trifecta: ${plural(routes.length, "attack route")}`)) + c.dim("   source -> private data -> way out"));
		routes.slice(0, max).forEach((r, i) => {
			out.push(`  ${i + 1}. ${badge(r.severity, c)} ${p(r.source)}${c.dim(" -> ")}${c.magenta(p(r.readersLabel))}${c.dim(" -> ")}${p(r.sink)}`);
			if (i === 0) for (const n of r.narrative) out.push(c.dim(`       ${p(n)}`));
		});
		if (routes.length > max) out.push(c.dim(`  ... and ${routes.length - max} more`));
		out.push(c.dim(`  Total: ${plural(total, "attack path")} across these routes (one per source, private-data tool and sink).`));
		out.push("");
		const cut = c.green(p(report.fix.minimalCut.join(", ")));
		if (report.fix.approximate) out.push(`${c.bold("Suggested fix:")} disable ${cut} to break all ${plural(routes.length, "route")} (${plural(total, "path")}). There are too many tools and paths to prove this is the smallest such set.`);
		else out.push(`${c.bold("Minimal fix:")} disable ${cut} to break all ${plural(routes.length, "route")} (${plural(total, "path")}).`);
		out.push("");
	} else if (report.tools.length) out.push(c.green("No lethal-trifecta path among the enabled tools."), "");
	const k = report.summary.counts;
	out.push(`${c.bold("Summary:")} ${c.red(`${k.critical} critical`)}, ${c.red(`${k.high} high`)}, ${c.yellow(`${k.medium} medium`)}, ${c.cyan(`${k.low} low`)}, ${k.info} info`);
	return out.join("\n") + "\n";
}
function formatFinding(f, opts, index) {
	const c = opts.colors;
	const p = printable;
	const lines = [];
	const loc = f.span ? `${p(f.span.file)}:${index.lineCol(opts.sources[f.span.file], f.span.start)}` : "";
	lines.push(`${badge(f.severity, c)} ${c.bold(p(f.title))}`);
	lines.push(`   ${c.cyan(loc)}  ${c.dim(f.rule)}${f.server ? c.dim(`  server=${p(f.server)}`) : ""}${f.tool ? c.dim(` tool=${p(f.tool)}`) : ""}`);
	lines.push(`   ${p(stripFindingRefs(f.message))}`);
	if (f.decoded) lines.push(`   ${c.bold("decoded:")} ${c.magenta(p(f.decoded))}`);
	else if (f.evidence) lines.push(`   ${c.bold("evidence:")} ${p(stripFindingRefs(f.evidence))}`);
	lines.push("");
	return lines;
}
/** Agent view with control characters made visible and hidden runs highlighted. */
function formatReveal(agentView, colors) {
	return printableLines(agentView).replace(/⟦([^⟧]*)⟧/g, (_, inner) => colors.inverse(colors.magenta(`⟦${inner}⟧`)));
}
// src/cli/main.ts
var VERSION = {
	name: "agent-xray",
	version: "0.1.0",
	description: "Static analyzer that shows what an AI coding agent sees: hidden instructions, poisoned MCP tool descriptions, risky MCP configs, and cross-server lethal-trifecta attack paths.",
	license: "MIT",
	type: "module",
	bin: { "agent-xray": "dist/cli.js" },
	files: [
		"dist",
		"README.md",
		"LICENSE"
	],
	engines: { "node": ">=20" },
	scripts: {
		"dev": "vite",
		"build": "npm run build:web && npm run build:cli",
		"build:web": "vite build",
		"build:cli": "vite build --config vite.cli.config.ts",
		"preview": "vite preview",
		"test": "vitest run",
		"bench": "node bench/run.ts",
		"typecheck": "tsc --noEmit -p tsconfig.json",
		"samples": "node scripts/gen-samples.ts",
		"prepare": "node scripts/prepare.mjs"
	},
	dependencies: {
		"jsonc-parser": "3.3.1",
		"smol-toml": "1.9.1"
	},
	devDependencies: {
		"@types/node": "26.6.11",
		"char-out": "3.0.0",
		"cytoscape": "3.35.0",
		"preact": "11.3.0",
		"typescript": "7.0.2",
		"vite": "8.4.1",
		"vitest": "5.1.2"
	}
}.version;
var HELP = `agent-xray ${VERSION}
Show what an AI coding agent sees: hidden instructions, poisoned MCP tools,
risky MCP configs and lethal-trifecta attack paths. Nothing is executed or sent.

Usage:
  agent-xray scan [paths...] [options]
      --format text|json|sarif   output format (default: text)
      --out <file>               write output to a file instead of stdout
      --fail-on <severity>       exit 1 if a finding is at or above: critical|high|medium|low|none (default: none);
                                 exit 2 if a named path is missing or a file cannot be read
      --disable <id>             treat a tool ('server/tool') or server ('server:<name>') as switched off; repeatable
  agent-xray pin [paths...] [--lock <file>] [--check]
      write tool-definition hashes to ${LOCKFILE_NAME}, or with --check compare and exit 1 on changes
  agent-xray reveal <file>
      print the file as the agent reads it, with hidden text decoded in ⟦ ⟧

Options:
  -h, --help       show this help
  -v, --version    show the version
`;
var UsageError = class extends Error {};
function run(argv, io) {
	const [command, ...rest] = argv;
	try {
		switch (command) {
			case "scan": return scan(rest, io);
			case "pin": return pin(rest, io);
			case "reveal": return reveal(rest, io);
			case "-v":
			case "--version":
				io.stdout(VERSION + "\n");
				return 0;
			case void 0:
			case "-h":
			case "--help":
			case "help":
				io.stdout(HELP);
				return command === void 0 ? 2 : 0;
			default: throw new UsageError(`unknown command "${command}"`);
		}
	} catch (e) {
		if (e instanceof UsageError || e instanceof TypeError && "code" in e && String(e.code).startsWith("ERR_PARSE_ARGS")) {
			io.stderr(`agent-xray: ${printable(e.message)}\nRun "agent-xray --help" for usage.\n`);
			return 2;
		}
		throw e;
	}
}
var FAIL_LEVELS = [
	"critical",
	"high",
	"medium",
	"low",
	"none"
];
function scan(args, io) {
	const { values, positionals } = parseArgs({
		args,
		allowPositionals: true,
		options: {
			format: {
				type: "string",
				default: "text"
			},
			out: { type: "string" },
			"fail-on": {
				type: "string",
				default: "none"
			},
			disable: {
				type: "string",
				multiple: true
			},
			help: {
				type: "boolean",
				short: "h"
			}
		}
	});
	if (values.help) {
		io.stdout(HELP);
		return 0;
	}
	const format = values.format;
	if (![
		"text",
		"json",
		"sarif"
	].includes(format)) throw new UsageError(`--format must be text, json or sarif, got "${format}"`);
	const failOn = values["fail-on"];
	if (!FAIL_LEVELS.includes(failOn)) throw new UsageError(`--fail-on must be one of ${FAIL_LEVELS.join(", ")}, got "${failOn}"`);
	const collected = collectFiles(positionals.length ? positionals : ["."], io.cwd);
	if (reportMissing(collected, io)) return 2;
	const { files } = collected;
	const bundle = loadBundleFromFiles(files, {
		disabled: values.disable ?? [],
		unread: collected.unread
	});
	const report = analyze(bundle);
	const sources = Object.fromEntries(files.map((f) => [f.path, f.content]));
	let output;
	if (format === "json") output = JSON.stringify({
		version: VERSION,
		files: bundle.files.map((f) => ({
			name: f.name,
			kind: f.kind,
			...f.server ? { server: f.server } : {}
		})),
		report
	}, null, 2) + "\n";
	else if (format === "sarif") output = JSON.stringify(toSarif(report, {
		toolVersion: VERSION,
		sources
	}), null, 2) + "\n";
	else output = formatReport(report, {
		colors: makeColors(values.out ? false : colorEnabled(io.env, io.isTTY)),
		sources,
		version: VERSION,
		fileCount: files.length,
		notes: collected.notes
	});
	if (values.out) {
		try {
			writeFileSync(resolve(io.cwd, values.out), output);
		} catch (e) {
			io.stderr(`agent-xray: cannot write ${printable(values.out)}: ${e instanceof Error ? printable(e.message) : "write failed"}\n`);
			return 2;
		}
		io.stderr(`agent-xray: wrote ${format} report to ${printable(values.out)}\n`);
	} else io.stdout(output);
	if (reportIoErrors(collected, io)) return 2;
	if (failOn === "none") return 0;
	const threshold = SEVERITY_RANK[failOn];
	return report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
}
/** Explicitly named paths that do not exist; returns true when there were any. */
function reportMissing(collected, io) {
	for (const m of collected.missing) io.stderr(`agent-xray: no such file or directory: ${printable(m)}\n`);
	return collected.missing.length > 0;
}
function reportIoErrors(collected, io) {
	for (const e of collected.ioErrors) io.stderr(`agent-xray: cannot read ${printable(e.path)}: ${printable(e.reason)}\n`);
	return collected.ioErrors.length > 0;
}
function pin(args, io) {
	const { values, positionals } = parseArgs({
		args,
		allowPositionals: true,
		options: {
			lock: {
				type: "string",
				default: LOCKFILE_NAME
			},
			check: {
				type: "boolean",
				default: false
			}
		}
	});
	const lockPath = resolve(io.cwd, values.lock);
	const collected = collectFiles(positionals.length ? positionals : ["."], io.cwd);
	if (reportMissing(collected, io) || reportIoErrors(collected, io)) return 2;
	const tools = collectPinnableTools(loadBundleFromFiles(collected.files));
	const current = createLockfile(tools);
	if (!values.check) {
		try {
			writeFileSync(lockPath, serializeLockfile(current));
		} catch (e) {
			io.stderr(`agent-xray: cannot write ${printable(values.lock)}: ${e instanceof Error ? printable(e.message) : "write failed"}\n`);
			return 2;
		}
		io.stdout(`Pinned ${tools.length} tool definition${tools.length === 1 ? "" : "s"} to ${values.lock}\n`);
		return 0;
	}
	if (!existsSync(lockPath)) throw new UsageError(`lockfile ${values.lock} not found; run "agent-xray pin" first`);
	let lockText;
	try {
		lockText = readFileSync(lockPath, "utf8");
	} catch (e) {
		io.stderr(`agent-xray: cannot read ${printable(values.lock)}: ${e instanceof Error ? printable(e.message) : "read failed"}\n`);
		return 2;
	}
	const lock = parseLockfile(lockText);
	if (!lock) throw new UsageError(`${values.lock} is not a valid ${LOCKFILE_NAME}`);
	const diff = diffLockfile(lock, current);
	const lines = [];
	for (const c of diff.changed) lines.push(`changed  ${printable(c.id)}  (${c.fields.map(printable).join(", ")})`);
	for (const id of diff.added) lines.push(`added    ${printable(id)}`);
	for (const id of diff.removed) lines.push(`removed  ${printable(id)}`);
	if (!lines.length) {
		io.stdout(`All ${tools.length} tool definitions match ${values.lock}\n`);
		return 0;
	}
	io.stdout(lines.join("\n") + "\n");
	return 1;
}
function reveal(args, io) {
	const { positionals } = parseArgs({
		args,
		allowPositionals: true,
		options: {}
	});
	const file = positionals[0];
	if (!file) throw new UsageError("reveal needs a file");
	const path = resolve(io.cwd, file);
	if (!existsSync(path)) throw new UsageError(`file not found: ${printable(file)}`);
	let text;
	try {
		const buf = readFileSync(path);
		text = decodeText(buf) ?? buf.toString("utf8");
	} catch (e) {
		io.stderr(`agent-xray: cannot read ${printable(file)}: ${e instanceof Error ? printable(e.message) : "read failed"}\n`);
		return 2;
	}
	const runs = scanHidden(text);
	const view = renderReveal(file, text, runs);
	const colors = makeColors(colorEnabled(io.env, io.isTTY));
	io.stdout(formatReveal(view.agentView, colors));
	if (!view.agentView.endsWith("\n")) io.stdout("\n");
	io.stderr(`agent-xray: ${runs.length} hidden run${runs.length === 1 ? "" : "s"} in ${printable(file)}\n`);
	return 0;
}
// src/cli/bin.ts
process.exitCode = run(process.argv.slice(2), {
	stdout: (s) => process.stdout.write(s),
	stderr: (s) => process.stderr.write(s),
	cwd: process.cwd(),
	env: process.env,
	isTTY: process.stdout.isTTY
});
export {};
