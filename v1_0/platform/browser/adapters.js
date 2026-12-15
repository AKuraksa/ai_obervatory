// Exact-origin adapters. Scope every signal to a verified composer.
function adapter(id,editor,send,container,remove){
 adapters.set(id,{editor,send,container,remove});
}
adapter('chatgpt','#prompt-textarea','button[data-testid="send-button"]','[data-testid="composer"],#composer-background','button[data-testid="remove-attachment"]');
adapter('claude','.ProseMirror[contenteditable=true]','button[aria-label="Send"]','[data-testid="chat-input"]','button[aria-label="Remove attachment"]');
adapter('gemini','rich-textarea .ql-editor','button.send-button','input-area-v2','button[aria-label="Remove file"]');
adapter('copilot','#userInput','button[aria-label="Submit"]','[data-testid="composer"]','button[aria-label="Remove file"]');
adapter('perplexity','#ask-input[contenteditable=true]','button[aria-label="Submit"]','[data-testid="ask-input"]','button[aria-label="Remove attachment"]');
adapter('deepseek','textarea#chat-input','button[type="submit"]','[data-testid="chat-input"]','button[aria-label="Remove file"]');
